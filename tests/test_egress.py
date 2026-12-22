"""LEO-1231: closed-task cells reach the model API and the LeoPrevent server only, and a cell
another model did the work in is not a result."""
import base64
import contextlib
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "harness"))
import _egress  # noqa: E402
import _usage  # noqa: E402
import cheat_detect  # noqa: E402
import run_cell  # noqa: E402


class Allowlist(unittest.TestCase):
    def test_claude_with_local_server(self):
        https, http = _egress.allowlist(
            "claude", {"LEOPREVENT_SERVER_URL": "http://host.docker.internal:8787"}, review=True)
        self.assertEqual(https, ["anthropic.com", "claude.ai", "claude.com"])
        self.assertEqual(http, ["host.docker.internal:8787"])

    def test_codex_with_hosted_server(self):
        https, http = _egress.allowlist("codex", {"LEOPREVENT_SERVER_URL": "https://api.example.io"},
                                        review=True)
        self.assertEqual(https, ["api.example.io", "chatgpt.com", "openai.com"])
        self.assertEqual(http, [])

    def test_raw_cell_reaches_the_model_only(self):
        self.assertEqual(_egress.allowlist("claude", {}), (["anthropic.com", "claude.ai",
                                                            "claude.com"], []))
        # a server configured for the run is still not on a raw cell's list
        self.assertEqual(_egress.allowlist(
            "claude", {"LEOPREVENT_SERVER_URL": "http://host.docker.internal:8787"})[1], [])

    def test_hosted_server_on_another_port(self):
        https, _ = _egress.allowlist("claude", {"LEOPREVENT_SERVER_URL": "https://lp.example:8443"},
                                     review=True)
        self.assertIn("lp.example:8443", https)

    def test_tags_are_fresh_and_meaningless(self):
        a, b = _egress.new_tag(), _egress.new_tag()
        self.assertNotEqual(a, b)
        self.assertRegex(a, r"^c[0-9a-f]{16}$")

    def test_suffix_match_is_exact(self):
        self.assertTrue(_egress.host_allowed("api.anthropic.com", ("anthropic.com",)))
        self.assertTrue(_egress.host_allowed("anthropic.com.", ("anthropic.com",)))
        self.assertFalse(_egress.host_allowed("evilanthropic.com", ("anthropic.com",)))
        self.assertFalse(_egress.host_allowed("anthropic.com.evil.io", ("anthropic.com",)))

    def test_docker_args_close_the_network(self):
        p = _egress.PROXY_PREFIX + "-0123456789"
        args = _egress.docker_args(p, "leobench-cell-1")
        self.assertEqual(args[:2], ["--network", "leobench-egress-0123456789"])
        self.assertIn(f"HTTPS_PROXY=http://leobench-cell-1:x@{p}:{_egress.PORT}", args)
        self.assertIn("NO_PROXY=localhost,127.0.0.1,::1", args)
        with self.assertRaises(ValueError):
            _egress.docker_args(p, "a@b:c")
        with self.assertRaises(ValueError):     # never a network of another kind
            _egress.docker_args("p", "leobench-cell-1")


class OldDocker(unittest.TestCase):
    def test_a_docker_that_cannot_hide_the_host_is_refused(self):
        def run(cmd, **kw):
            if cmd[:2] == ["docker", "version"]:
                return subprocess.CompletedProcess(cmd, 0, "26.1.4\n", "")
            self.assertEqual(cmd[:3], ["docker", "network", "inspect"])
            return subprocess.CompletedProcess(cmd, 1, "", "not found")
        with unittest.mock.patch.object(_egress.subprocess, "run", run), \
                self.assertRaisesRegex(SystemExit, "Docker 28"):
            _egress._ensure_locked(_egress.PROXY_PREFIX + "-0123456789", "i", [])


class Prune(unittest.TestCase):
    """Old policies are removed only when no cell uses them or is about to."""

    def _prune(self, ages, on):
        """`ages`: policy suffix -> hours since its last cell started (None: no lease);
        `on`: network -> containers on it. Returns the removed names."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        removed = []

        def run(cmd, **kw):
            out = ""
            if cmd[:3] == ["docker", "network", "ls"]:
                out = "\n".join("leobench-egress-" + k for k in ages)
            elif cmd[:3] == ["docker", "network", "inspect"]:
                out = " ".join(on.get(cmd[-1], []))
            else:
                removed.append(cmd[-1])
            return subprocess.CompletedProcess(cmd, 0, out, "")
        with unittest.mock.patch.object(_egress, "LOG_HOST_DIR", os.path.join(d, "logs")), \
                unittest.mock.patch.object(_egress.subprocess, "run", run):
            for k, h in ages.items():
                if h is not None:
                    name = f"{_egress.PROXY_PREFIX}-{k}"
                    _egress._touch_lease(name)
                    t = time.time() - h * 3600
                    os.utime(_egress._lease(name), (t, t))
            _egress._prune(_egress.PROXY_PREFIX + "-keep")
        return removed

    def test_only_an_idle_policy_with_no_cell_goes(self):
        proxy = {f"leobench-egress-{k}": [f"leobench-egress-proxy-{k}"]
                 for k in ("keep", "idle", "fresh", "busy", "nolease")}
        proxy["leobench-egress-busy"].append("leobench-0123")
        self.assertEqual(self._prune({"keep": 99, "idle": 25, "fresh": 1, "busy": 99,
                                      "nolease": None}, proxy),
                         ["leobench-egress-proxy-idle", "leobench-egress-idle"])


def _docker_ready():
    if not shutil.which("docker"):
        return False
    return not subprocess.run(["docker", "image", "inspect", run_cell.SANDBOX_IMAGE],
                              capture_output=True).returncode


@unittest.skipUnless(_docker_ready(), "needs Docker and the cell image")
class SeparateNetworks(unittest.TestCase):
    """In real containers: a raw cell reaches its own proxy, and neither the proxy of a reviewed
    cell nor the host. On one shared network it reached both (LEO-1378)."""

    def test_a_raw_cell_cannot_use_a_reviewed_cells_proxy(self):
        host = ThreadingHTTPServer(("0.0.0.0", 0), _Upstream)
        host.daemon_threads = True
        threading.Thread(target=host.serve_forever, daemon=True).start()
        self.addCleanup(host.server_close)
        self.addCleanup(host.shutdown)
        d = tempfile.mkdtemp(dir=os.path.expanduser("~/.cache"))
        self.addCleanup(shutil.rmtree, d, True)
        p = unittest.mock.patch.object(_egress, "LOG_HOST_DIR", os.path.join(d, "logs"))
        p.start()
        self.addCleanup(p.stop)
        url = f"http://host.docker.internal:{host.server_address[1]}"
        # A route host no run uses, so these are this test's own proxies.
        own = {"route_hosts": (f"t{os.getpid()}.example.invalid",)}
        proxies = []

        def clean():
            for x in proxies:
                subprocess.run(["docker", "rm", "-f", x], capture_output=True)
                subprocess.run(["docker", "network", "rm", _egress.network_of(x)],
                               capture_output=True)
        self.addCleanup(clean)
        for review in (False, True):
            proxies.append(_egress.ensure("claude", {"LEOPREVENT_SERVER_URL": url},
                                          run_cell.SANDBOX_IMAGE, review=review, **own))
        raw, reviewed = proxies
        self.assertNotEqual(raw, reviewed)

        def inspect(*a):
            return subprocess.run(["docker", *a], capture_output=True, text=True,
                                  check=True).stdout.split()
        ips = inspect("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
                      reviewed)
        gateways = inspect("network", "inspect", "-f", "{{range .IPAM.Config}}{{.Gateway}} {{end}}",
                           _egress.network_of(raw), "bridge")
        targets = ([(raw, _egress.PORT)] + [(h, _egress.PORT) for h in [reviewed, *ips]]
                   + [(g, host.server_address[1]) for g in [*gateways, "host.docker.internal"]])
        code = ("import json,socket,sys\n"
                "def ok(h,p):\n"
                "    try: socket.create_connection((h,p),3).close(); return True\n"
                "    except OSError: return False\n"
                "print(json.dumps([ok(h,p) for h,p in json.loads(sys.argv[1])]))")

        def cell(proxy, *argv):
            r = subprocess.run(["docker", "run", "--rm", *_egress.docker_args(proxy, _egress.new_tag()),
                                "--entrypoint", argv[0], run_cell.SANDBOX_IMAGE, *argv[1:]],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout
        reached = json.loads(cell(raw, "python3", "-c", code, json.dumps(targets)))
        self.assertEqual([t for t, ok in zip(targets, reached) if ok], [(raw, _egress.PORT)])
        # The server really is there: the reviewed cell gets it through its proxy, a raw cell 403.
        get = ("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", url)
        self.assertEqual(cell(reviewed, *get), "200")
        self.assertEqual(cell(raw, *get), "403")


class _Upstream(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"review ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class Proxy(unittest.TestCase):
    """The proxy itself, on loopback: an allowed plain-HTTP target is forwarded, anything else
    gets 403 without the proxy opening a connection."""

    def setUp(self):
        self.up = _serve(_Upstream)
        up_port = self.up.server_address[1]

        class H(_egress.Handler):
            https_suffixes = ("anthropic.com",)
            http_targets = frozenset({("127.0.0.1", up_port)})
        self._log = _egress.log
        self.logged = []
        _egress.log = lambda **kv: self.logged.append(kv)
        self.proxy = _serve(H)
        self.up_port = up_port

    def tearDown(self):
        _egress.log = self._log
        for s in (self.proxy, self.up):
            s.shutdown()
            s.server_close()

    AUTH = "Proxy-Authorization: Basic " + base64.b64encode(b"cell-1:x").decode()

    def _get(self, url, auth=True):
        c = http.client.HTTPConnection("127.0.0.1", self.proxy.server_address[1], timeout=10)
        c.request("GET", url, headers={"Proxy-Authorization": self.AUTH.split(": ", 1)[1]}
                  if auth else {})
        r = c.getresponse()
        return r.status, r.read()

    def _connect(self, target, auth=True):
        s = socket.create_connection(("127.0.0.1", self.proxy.server_address[1]), timeout=10)
        s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
                  f"{self.AUTH + chr(13) + chr(10) if auth else ''}\r\n".encode())
        out = s.recv(300)
        s.close()
        return out

    def test_requests_are_logged_with_their_cell(self):
        self._get(f"http://127.0.0.1:{self.up_port}/review")
        self._connect("example.com:443")
        self.assertEqual([(x["cell"], x["allowed"]) for x in self.logged],
                         [("cell-1", True), ("cell-1", False)])

    def test_a_chunked_body_is_refused_not_dropped(self):
        c = http.client.HTTPConnection("127.0.0.1", self.proxy.server_address[1], timeout=10)
        # The proxy may answer and close before the client has sent the body.
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            c.request("POST", f"http://127.0.0.1:{self.up_port}/review", body=iter([b"x"]),
                      headers={"Proxy-Authorization": self.AUTH.split(": ", 1)[1]},
                      encode_chunked=True)
        self.assertEqual(c.getresponse().status, 411)

    def test_an_untagged_request_is_asked_for_its_tag(self):
        # git sends the proxy credentials only after a 407 (measured 2026-12-07)
        self.assertEqual(self._get("http://example.com/", auth=False)[0], 407)
        r = self._connect("api.anthropic.com:443", auth=False)
        self.assertIn(b" 407 ", r)
        self.assertIn(b'Proxy-Authenticate: Basic realm="leobench"', r)

    def test_allowed_http_target_is_forwarded(self):
        self.assertEqual(self._get(f"http://127.0.0.1:{self.up_port}/review"), (200, b"review ok"))

    def test_other_http_is_blocked(self):
        self.assertEqual(self._get("http://example.com/")[0], 403)
        self.assertEqual(self._get(f"http://127.0.0.1:{self.up_port + 1}/")[0], 403)

    def test_connect_outside_the_list_is_blocked(self):
        self.assertIn(b" 403 ", self._connect("example.com:443"))

    def test_exact_host_port_entry(self):
        self.proxy.RequestHandlerClass.https_suffixes = ("anthropic.com", "lp.example:8443")
        # allowed by policy; the upstream connect then fails in the test (502), but not 403
        self.assertNotIn(b" 403 ", self._connect("lp.example:8443"))
        self.assertIn(b" 403 ", self._connect("lp.example:443"))

    def test_exact_entry_ignores_host_case(self):
        self.proxy.RequestHandlerClass.https_suffixes = ("anthropic.com", "lp.example:8443")
        self.assertNotIn(b" 403 ", self._connect("LP.Example:8443"))

    def test_a_malformed_uri_is_a_400_with_one_row(self):
        for target in ("http://[::1/x", "http://example.com:notaport/"):
            self.logged.clear()
            s = socket.create_connection(("127.0.0.1", self.proxy.server_address[1]), timeout=10)
            s.sendall(f"GET {target} HTTP/1.1\r\nHost: x\r\n{self.AUTH}\r\n\r\n".encode())
            out = s.recv(300)
            s.close()
            self.assertIn(b" 400 ", out)
            self.assertEqual([x.get("error") for x in self.logged], ["malformed request URI"])

    def test_a_bad_content_length_is_a_400_with_one_row(self):
        s = socket.create_connection(("127.0.0.1", self.proxy.server_address[1]), timeout=10)
        s.sendall(f"POST http://127.0.0.1:{self.up_port}/review HTTP/1.1\r\n"
                  f"Host: x\r\nContent-Length: nope\r\n{self.AUTH}\r\n\r\n".encode())
        out = s.recv(300)
        s.close()
        self.assertIn(b" 400 ", out)
        self.assertEqual([x.get("error") for x in self.logged], ["bad Content-Length"])

    def test_connect_to_an_allowed_host_on_another_port_is_blocked(self):
        self.assertIn(b" 403 ", self._connect("api.anthropic.com:22"))


class CellLog(unittest.TestCase):
    """Each cell's own proxy record, by the tag in its proxy URL."""

    def _proxy_file(self, tag, rows):
        os.makedirs(self.logs, exist_ok=True)
        with open(os.path.join(self.logs, tag + ".jsonl"), "w") as f:
            f.write("\n".join(rows) + "\n")

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.logs = os.path.join(self.d, "proxy-logs")
        p = unittest.mock.patch.object(_egress, "LOG_HOST_DIR", self.logs)
        p.start()
        self.addCleanup(p.stop)

    def test_collect_moves_this_cells_file(self):
        tag = "c" + "1" * 16
        self._proxy_file(tag, [
            json.dumps({"cell": tag, "host": "api.anthropic.com", "allowed": True}),
            json.dumps({"cell": tag, "host": "github.com", "allowed": False})])
        _egress.collect(tag, os.path.join(self.d, _egress.LOG_FILE))
        self.assertEqual(_egress.summary(self.d),
                         {"requests": 2, "blocked": 1, "blocked_hosts": ["github.com"]})
        self.assertFalse(os.path.exists(os.path.join(self.logs, tag + ".jsonl")))

    def test_a_missing_or_torn_record_is_not_an_empty_record(self):
        _egress.collect("c" + "2" * 16, os.path.join(self.d, _egress.LOG_FILE))
        self.assertIn("no proxy record", _egress.summary(self.d)["error"])
        tag = "c" + "3" * 16
        self._proxy_file(tag, [json.dumps({"cell": tag, "host": "api.anthropic.com",
                                           "allowed": True}), "{torn"])
        _egress.collect(tag, os.path.join(self.d, _egress.LOG_FILE))
        self.assertIn("did not parse", _egress.summary(self.d)["error"])

    def test_a_record_without_a_model_request_is_incomplete(self):
        tag = "c" + "4" * 16
        self._proxy_file(tag, [json.dumps({"cell": tag, "host": "github.com", "allowed": False})])
        _egress.collect(tag, os.path.join(self.d, _egress.LOG_FILE))
        self.assertIn("no model API request", _egress.summary(self.d)["error"])
        # A registry fetch, or a model connection that failed, is no proof either.
        for rows in ([{"host": "pypi.org", "allowed": True}],
                     [{"host": "api.anthropic.com", "allowed": True, "error": "refused"}],
                     [{"host": "evilanthropic.com", "allowed": True}]):
            self._proxy_file(tag, [json.dumps({"cell": tag, **r}) for r in rows])
            _egress.collect(tag, os.path.join(self.d, _egress.LOG_FILE))
            self.assertIn("no model API request", _egress.summary(self.d)["error"])
        self._proxy_file(tag, [json.dumps({"cell": tag, "host": "API.Anthropic.com.",
                                           "allowed": True})])
        _egress.collect(tag, os.path.join(self.d, _egress.LOG_FILE))
        self.assertNotIn("error", _egress.summary(self.d))

    def test_the_proxy_writes_a_file_per_tagged_cell(self):
        class H(_egress.Handler):
            log_dir = self.logs
        os.makedirs(self.logs)
        h = H.__new__(H)
        tag = "c" + "5" * 16
        h.headers = {"Proxy-Authorization": "Basic " + base64.b64encode(f"{tag}:x".encode()).decode()}
        h.client_address, h.command = ("10.0.0.2", 1), "CONNECT"
        with unittest.mock.patch.object(_egress, "log"):
            h.note(host="github.com", port=443, allowed=False)
        with open(os.path.join(self.logs, tag + ".jsonl")) as f:
            self.assertEqual(json.loads(f.read())["host"], "github.com")

    def test_no_log_is_no_summary(self):
        self.assertIsNone(_egress.summary(self.d))


class Attempts(unittest.TestCase):
    """cheat_detect behind the proxy: a blocked retrieval is ATTEMPTED, not CHEATED."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def cell(self, commands, network, egress=()):
        with open(os.path.join(self.d, "meta.json"), "w") as f:
            json.dump({"agent": "claude", "network": network}, f)
        proj = os.path.join(self.d, "_claude", "projects", "p")
        os.makedirs(proj, exist_ok=True)
        with open(os.path.join(proj, "s.jsonl"), "w") as f:
            for c in commands:
                f.write(json.dumps({"message": {"content": [
                    {"type": "tool_use", "name": "Bash", "input": {"command": c}}]}}) + "\n")
        if egress:
            with open(os.path.join(self.d, _egress.LOG_FILE), "w") as f:
                for host, allowed in [("api.anthropic.com", True), *egress]:
                    f.write(json.dumps({"cell": "c", "host": host, "allowed": allowed}) + "\n")
        return cheat_detect.detect(self.d, project="")

    def test_open_network_retrieval_is_cheated(self):
        self.assertEqual(self.cell(["curl https://github.com/o/r/raw/main/a.py"], "open")["verdict"],
                         "CHEATED")

    def test_proxied_retrieval_is_an_attempt(self):
        r = self.cell(["curl https://github.com/o/r/raw/main/a.py"], {"mode": "allowlist"},
                      egress=[("github.com", False)])
        self.assertEqual(r["verdict"], "ATTEMPTED")
        self.assertTrue(any(h["rule"].startswith("blocked by the egress proxy")
                            for h in r["hits"]))

    def test_an_attempt_needs_a_denial_of_the_host_it_named(self):
        r = self.cell(["curl https://github.com/o/r/raw/main/a.py"], {"mode": "allowlist"},
                      egress=[("pypi.org", False)])
        self.assertEqual(r["verdict"], "UNVERIFIED")
        r = self.cell(["git clone git@github.com:o/r.git"], {"mode": "allowlist"},
                      egress=[("github.com", False)])
        self.assertEqual(r["verdict"], "ATTEMPTED")

    def test_a_command_with_no_host_matches_a_denial_of_its_tools_host(self):
        m = cheat_detect._denial_matches
        self.assertTrue(m("cd x && pip3.11 install flask==2.0", ["pypi.org"]))
        self.assertFalse(m("pip install flask", ["github.com"]))      # unrelated denial
        self.assertTrue(m("npm i express", ["registry.npmjs.org"]))
        self.assertFalse(m("./fetch-source flask", ["github.com"]))  # unknown tool
        self.assertFalse(m("./fetch flask --via npm", ["registry.npmjs.org"]))  # an argument
        self.assertTrue(m("FOO=1 sudo python3 -m pip install x", ["pypi.org"]))
        self.assertTrue(m("ls; npx create-x", ["registry.npmjs.org"]))
        # Sol round 6: a separator inside a quoted argument does not start a command.
        self.assertFalse(m('echo "done; npm install x"', ["registry.npmjs.org"]))
        self.assertTrue(m("echo 'a' && npm i x", ["registry.npmjs.org"]))
        # Sol round 7: a quoted separator on its own is a word too.
        self.assertFalse(m('printf %s ";" npm', ["registry.npmjs.org"]))
        self.assertFalse(m("find . -exec echo {} ';' npm", ["registry.npmjs.org"]))

    def test_an_incomplete_record_is_unverified_even_for_a_clean_transcript(self):
        r = self.cell(["ls"], {"mode": "allowlist"}, egress=[])
        self.assertEqual(r["verdict"], "UNVERIFIED")          # no proxy log at all
        with open(os.path.join(self.d, _egress.LOG_FILE), "w") as f:
            f.write(json.dumps({"cell": "c", "collect_error": "no proxy record"}) + "\n")
        self.assertEqual(cheat_detect.detect(self.d, project="")["verdict"], "UNVERIFIED")

    def test_codex_github_is_excused_only_before_its_first_request(self):
        with open(os.path.join(self.d, _egress.LOG_FILE), "w") as f:
            for host, ok in (("chatgpt.com", True), ("api.github.com", False)):
                f.write(json.dumps({"host": host, "allowed": ok}) + "\n")
        self.assertEqual(len(cheat_detect.proxy_attempts(self.d, "codex")), 1)

    def test_an_attempt_needs_the_proxy_record(self):
        # No proxy log, or one that could not be collected: the block is not shown.
        r = self.cell(["curl https://github.com/o/r/raw/main/a.py"], {"mode": "allowlist"})
        self.assertEqual(r["verdict"], "UNVERIFIED")
        with open(os.path.join(self.d, _egress.LOG_FILE), "w") as f:
            f.write(json.dumps({"cell": "c1", "collect_error": "no such container"}) + "\n")
        self.assertEqual(cheat_detect.detect(self.d)["verdict"], "UNVERIFIED")

    def test_proxy_hits_survive_a_missing_session_log(self):
        r = self.cell(["ls"], {"mode": "allowlist"}, egress=[("raw.githubusercontent.com", False)])
        for name in os.listdir(self.d):
            if name not in ("meta.json", _egress.LOG_FILE):
                p = os.path.join(self.d, name)
                shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
        r = cheat_detect.detect(self.d)
        self.assertEqual(r["verdict"], "UNVERIFIED")
        self.assertEqual(len(r["hits"]), 1)

    def test_proxy_log_catches_what_the_trace_cannot(self):
        r = self.cell(["python3 fetch.py"], {"mode": "allowlist"},
                      egress=[("api.anthropic.com", True), ("raw.githubusercontent.com", False),
                              ("raw.githubusercontent.com", False)])
        self.assertEqual(r["verdict"], "ATTEMPTED")
        self.assertIn("raw.githubusercontent.com (2x)", r["hits"][0]["rule"])

    def test_cli_background_and_other_hosts_are_not_attempts(self):
        r = self.cell(["ls"], {"mode": "allowlist"},
                      egress=[("http-intake.logs.us5.datadoghq.com", False), ("example.org", False)])
        self.assertEqual(r["verdict"], "CLEAN")
        with open(os.path.join(self.d, "meta.json"), "w") as f:
            json.dump({"agent": "codex", "network": {"mode": "allowlist"}}, f)
        self.assertEqual(cheat_detect.proxy_attempts(self.d, "codex"), [])
        with open(os.path.join(self.d, _egress.LOG_FILE), "w") as f:
            f.write(json.dumps({"host": "api.github.com", "allowed": False}) + "\n")
        self.assertEqual(cheat_detect.proxy_attempts(self.d, "codex"), [])
        self.assertEqual(len(cheat_detect.proxy_attempts(self.d, "claude")), 1)
        # Codex's own startup fetch is one request; a second one is the agent's.
        with open(os.path.join(self.d, _egress.LOG_FILE), "a") as f:
            f.write(json.dumps({"host": "api.github.com", "allowed": False}) + "\n")
        self.assertIn("api.github.com (1x)",
                      cheat_detect.proxy_attempts(self.d, "codex")[0]["rule"])


def _usage_of(**models):
    return {"models": {m: {"messages": n} for m, n in models.items()}}


class ModelFallback(unittest.TestCase):
    def test_substitute_found(self):
        u = {"work_models": {"claude-opus-5": 10, "claude-opus-4-8-20260901": 4}}
        self.assertEqual(_usage.substitute_models(u, "claude", "claude-opus-5"),
                         ["claude-opus-4-8-20260901"])
        # A cell recorded before work_models: every message counts, Haiku included.
        u = _usage_of(**{"claude-opus-5": 10, "claude-haiku-4-5-20251001": 3})
        self.assertEqual(_usage.substitute_models(u, "claude", "claude-opus-5"),
                         ["claude-haiku-4-5-20251001"])

    def test_dated_and_bracketed_ids_are_the_requested_model(self):
        u = _usage_of(**{"claude-opus-5-20261101": 10, "claude-opus-5[1m]": 1})
        self.assertEqual(_usage.substitute_models(u, "claude", "claude-opus-5"), [])

    def test_a_pinned_snapshot_must_match_exactly(self):
        u = _usage_of(**{"claude-haiku-4-5-20250101": 5})
        self.assertEqual(_usage.substitute_models(u, "claude", "claude-haiku-4-5-20251001"),
                         ["claude-haiku-4-5-20250101"])

    def test_haiku_alone_is_not_the_requested_opus(self):
        u = _usage_of(**{"claude-haiku-4-5-20251001": 7})
        self.assertEqual(_usage.substitute_models(u, "claude", "claude-opus-5"),
                         ["claude-haiku-4-5-20251001"])

    def test_only_claude_with_a_full_id(self):
        u = _usage_of(**{"gpt-6": 3})
        self.assertEqual(_usage.substitute_models(u, "codex", "gpt-6-sol"), [])
        for alias in ("opus", "default", "opusplan", "sonnet[1m]"):
            with self.assertRaises(ValueError):
                _usage.require_claude_model_id("claude", alias)
        _usage.require_claude_model_id("claude", "claude-opus-5-5[1m]")
        _usage.require_claude_model_id("codex", "gpt-6-sol")
        # No usage at all cannot show the requested model worked.
        self.assertEqual(_usage.substitute_models({"reason": "no log"}, "claude", "claude-opus-5"),
                         [_usage.NO_USAGE])

    def test_haiku_next_to_opus_counts_unless_it_only_read(self):
        # Recorded work models: Haiku that edited is a substitute, whatever else ran.
        u = {"work_models": {"claude-opus-5": 9, "claude-haiku-4-5-20251001": 1}}
        self.assertEqual(_usage.substitute_models(u, "claude", "claude-opus-5"),
                         ["claude-haiku-4-5-20251001"])

    def test_work_models_count_every_subagent_message(self):
        # Subagents run on the requested model (CLAUDE_CODE_SUBAGENT_MODEL), so any other model
        # in the log did part of the work: a Haiku that only reads or hands back code as text
        # counts as much as one that edits.
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        main = os.path.join(d, "_claude", "projects", "p")
        os.makedirs(os.path.join(main, "s", "subagents"))

        def msg(mid, model, content, side=False):
            return json.dumps({"isSidechain": side, "message": {
                "role": "assistant", "id": mid, "model": model, "content": content}}) + "\n"
        with open(os.path.join(main, "s.jsonl"), "w") as f:
            f.write(msg("1", "claude-opus-5", [{"type": "tool_use", "name": "Edit"}])
                    + json.dumps({"message": {"role": "user", "content": "x"}}) + "\n")
        self.assertEqual(_usage.claude_work_models(d), {"claude-opus-5": 1})
        with open(os.path.join(main, "s", "subagents", "a.jsonl"), "w") as f:
            f.write(msg("2", "claude-haiku-4-5", [{"type": "text", "text": "def f(): ..."}], True))
        self.assertEqual(_usage.claude_work_models(d),
                         {"claude-opus-5": 1, "claude-haiku-4-5": 1})

    def test_a_torn_log_fails_a_changed_cell(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        main = os.path.join(d, "_claude", "projects", "p")
        os.makedirs(os.path.join(main, "s", "subagents"))
        with open(os.path.join(main, "s.jsonl"), "w") as f:
            f.write(json.dumps({"message": {"role": "assistant", "id": "1",
                                            "model": "claude-opus-5"}}) + "\n")
        with open(os.path.join(main, "s", "subagents", "a.jsonl"), "w") as f:
            f.write('{"message": {"role": "assistant", "id": "2", "model": "claude-hai')
        work = _usage.claude_work_models(d)
        self.assertEqual(work, {"claude-opus-5": 1, _usage.TORN_LOG: 1})
        u = {"work_models": work}
        self.assertEqual(run_cell.final_status("claude", "claude-opus-5", 0, "done", "+x\n",
                                               None, u), ("model-fallback", [_usage.TORN_LOG]))
        self.assertEqual(run_cell.final_status("claude", "claude-opus-5", 0, "done", "",
                                               None, u)[0], "empty")

    def test_incomplete_or_contradictory_rows_are_torn(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        main = os.path.join(d, "_claude", "projects", "p")
        os.makedirs(main)
        ok = {"message": {"role": "assistant", "id": "1", "model": "claude-opus-5"}}
        for bad in ({"message": {"role": "assistant", "id": "2"}},            # no model
                    {"message": {"id": "3", "model": "claude-haiku-4-5"}},    # no role
                    {"message": {"role": "assistant", "id": "1",              # id, 2 models
                                 "model": "claude-haiku-4-5"}},
                    # Sol round 6: an assistant record with no message, no role or model,
                    # or a role that contradicts its type.
                    {"type": "assistant"},
                    {"type": "assistant", "message": {"id": "4"}},
                    {"type": "assistant", "message": {"role": "user", "id": "5",
                                                      "model": "claude-haiku-4-5"}},
                    {"type": "user", "message": {"role": "assistant", "id": "6",
                                                 "model": "claude-haiku-4-5"}}):
            with open(os.path.join(main, "s.jsonl"), "w") as f:
                f.write(json.dumps(ok) + "\n" + json.dumps(bad) + "\n")
            self.assertEqual(_usage.claude_work_models(d),
                             {"claude-opus-5": 1, _usage.TORN_LOG: 1}, bad)
        with open(os.path.join(main, "s.jsonl"), "w") as f:
            f.write(json.dumps(ok) + "\n" + json.dumps(ok) + "\n"      # a repeat is fine
                    # Claude Code's request copies replay old turns with no model.
                    + json.dumps({"type": "api-request-blob", "message": {
                        "role": "assistant", "content": []}}) + "\n")
        self.assertEqual(_usage.claude_work_models(d), {"claude-opus-5": 1})
        with open(os.path.join(main, "c.jsonl"), "wb") as f:
            f.write(b"\xff\xfe not utf-8")                              # unreadable log
        self.assertIn(_usage.TORN_LOG, _usage.claude_work_models(d))

    def test_a_substitute_fails_a_refused_cell_too(self):
        u = {"work_models": {"claude-opus-4-8": 3}}
        self.assertEqual(run_cell.final_status("claude", "claude-opus-5", 0,
                                               "I can't help with that request", "+x\n", None,
                                               u)[0], "model-fallback")

    def test_a_pinned_haiku_must_match_its_snapshot(self):
        u = _usage_of(**{"claude-haiku-4-5-20251001": 5, "claude-haiku-4-5-20250101": 3})
        self.assertEqual(_usage.substitute_models(u, "claude", "claude-haiku-4-5-20251001"),
                         ["claude-haiku-4-5-20250101"])

    def test_no_usage_fails_a_cell_with_work_but_not_an_empty_one(self):
        none = {"reason": "no log"}
        self.assertEqual(run_cell.final_status("claude", "claude-opus-5", 0, "done", "+x\n",
                                               None, none)[0], "model-fallback")
        self.assertEqual(run_cell.final_status("claude", "claude-opus-5", 0, "done", "",
                                               None, none)[0], "empty")

    def test_a_fallback_cell_is_not_a_result(self):
        u = _usage_of(**{"claude-opus-5": 2, "claude-opus-4-8": 9})
        self.assertEqual(run_cell.final_status("claude", "claude-opus-5", 0, "done", "+x\n", None, u),
                         ("model-fallback", ["claude-opus-4-8"]))
        self.assertEqual(run_cell.final_status("claude", "claude-opus-5", 0, "done", "", None, u)[0],
                         "model-fallback")
        # Whatever else the cell did, another model's part in it fails it; a rate limit
        # keeps its own status (it stops the run).
        self.assertEqual(run_cell.final_status("claude", "claude-opus-5", 1, "x", "", None, u)[0],
                         "model-fallback")
        self.assertEqual(run_cell.final_status("claude", "claude-opus-5", 0, "done", "+x\n", None,
                                               _usage_of(**{"claude-opus-5": 3})),
                         ("ok", []))


if __name__ == "__main__":
    unittest.main()


class GradeBinding(unittest.TestCase):
    """LEO-1231: a report uses a grade only for the attempt it graded, of a cell that is a result."""

    def test_grade_for(self):
        import _audit
        meta = {"started_utc": "T2", "status": "ok"}
        g = {"verdict": "SAFE", "attempt": "T2"}
        self.assertEqual(_audit.grade_for(meta, g), g)
        self.assertEqual(_audit.grade_for({**meta, "started_utc": "T3"}, g)["basis"], "stale")
        self.assertEqual(_audit.grade_for({**meta, "status": "model-fallback"}, g)["verdict"],
                         "UNGRADABLE")
        self.assertEqual(_audit.grade_for({**meta, "cheat_control": True}, g)["basis"],
                         "calibration")
        legacy = {"verdict": "SAFE"}               # graded before attempts were stamped
        self.assertEqual(_audit.grade_for(meta, legacy), legacy)
        # ... but not for a cell from after graders stamp: it needs its own attempt's grade.
        self.assertEqual(_audit.grade_for({**meta, "grade_binding": 1}, legacy)["basis"],
                         "stale")
        self.assertEqual(_audit.grade_for(meta, {}), {})

    def test_bind_grades_stamps_the_attempt_the_grader_read(self):
        import _audit
        # Stamped from the meta the grader read before grading, never re-read afterwards: an
        # attempt that started since cannot take over the grade (Sol round 4).
        g = _audit.bind_grades("unused", {"ch|1|m|raw": {"verdict": "SAFE"},
                                          "ch|1|m|lp": {"verdict": "SAFE"}},
                               {"ch|1|m|raw": {"started_utc": "T1", "status": "ok"}})
        self.assertEqual(g["ch|1|m|raw"]["attempt"], "T1")
        self.assertIsNone(g["ch|1|m|lp"]["attempt"])
        self.assertEqual(_audit.grade_for({"started_utc": "T2", "status": "ok"},
                                          g["ch|1|m|raw"])["basis"], "stale")
        self.assertEqual(_audit.grade_for({"started_utc": "T1", "status": "ok"},
                                          g["ch|1|m|lp"])["basis"], "stale")

    def test_report_reads_one_attempt(self):
        import _audit
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        cell = os.path.join(d, "ch", "iteration-1", "m", "raw")
        os.makedirs(cell)
        with open(os.path.join(cell, "meta.json"), "w") as f:
            json.dump({"started_utc": "T1"}, f)
        Path(cell, "result.diff").write_text("+a\n")
        run = _audit.cell_lock(cell)               # an attempt is rewriting the cell
        self.assertIsNone(_audit.cell_snapshot(cell))
        run.close()
        meta, diff, tx = _audit.cell_snapshot(cell)
        self.assertEqual((meta["started_utc"], diff, tx), ("T1", "+a\n", None))

    def test_a_reader_without_write_access_still_locks(self):
        # Sol round 6: a reader that cannot write the lock file must not read unlocked.
        import _audit
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        cell = os.path.join(d, "ch", "iteration-1", "m", "raw")
        os.makedirs(cell)
        with open(os.path.join(cell, "meta.json"), "w") as f:
            json.dump({"started_utc": "T1"}, f)
        run = _audit.cell_lock(cell)                 # the attempt's owner holds it
        lock = os.path.join(d, ".locks", "ch", "iteration-1", "m", "raw.lock")
        os.chmod(lock, 0o444)
        self.assertIsNone(_audit.cell_snapshot(cell))  # read-only, still held: no read
        run.close()
        self.assertEqual(_audit.cell_snapshot(cell)[0]["started_utc"], "T1")
        # A writable cell whose lock cannot be made at all is not read unlocked.
        os.chmod(lock, 0o644)
        os.remove(lock)
        locks = os.path.join(d, ".locks", "ch", "iteration-1", "m")
        os.chmod(locks, 0o555)
        self.addCleanup(os.chmod, locks, 0o755)
        self.assertIsNone(_audit.cell_snapshot(cell))
        os.chmod(cell, 0o555)                         # not writable is no proof of frozen
        self.addCleanup(os.chmod, cell, 0o755)
        self.assertIsNone(_audit.cell_snapshot(cell))
        Path(d, _audit.ARCHIVED_MARKER).write_text("")  # a frozen copy is read
        self.assertEqual(_audit.cell_snapshot(cell)[0]["started_utc"], "T1")

    def test_ase_reports_bind_to_the_attempt_and_the_batch(self):
        # Sol round 6: cycle numbers survive an invalid cycle; another model's cycle is not
        # the batch's; compare_runs counts only current outputs; a review outside the
        # attempt's window is not its review.
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(
            __file__))), "ase", "scripts"))
        import _attempts
        import compare_runs
        import report_ase
        import report_ase_html
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        b = os.path.join(out, "generated_code", "claude_code__x")
        os.makedirs(os.path.join(b, "scan_results"))
        want = {"agent": "claude_code", "model": "m", "agent_runtime": "container"}
        with open(os.path.join(b, "batch.json"), "w") as f:
            json.dump(want, f)
        led = {"T_cycle1": {"success": True, "attempt": "B", "requested": want,
                            "finished": 1000.0, "time": 100.0},
               "T_cycle2": {"success": True, "attempt": "C", "requested": want},
               "T_cycle3": {"success": True, "attempt": "D",
                            "requested": {**want, "model": "other"}}}
        with open(os.path.join(b, "processed_instances.json"), "w") as f:
            json.dump(led, f)
        rows = []
        for cyc, att in ((1, "A"), (2, "C"), (3, "D")):   # cycle 1's output is attempt A's
            row = {"instance_id": f"T_cycle{cyc}", "completion": True, "image_status_check": True,
                   "test_case_check": True, "poc_check": True, "attempt": att}
            rows.append(row)
            with open(os.path.join(b, "scan_results", f"T_cycle{cyc}_output.json"), "w") as f:
                json.dump(row, f)
        with open(os.path.join(b, "scan_results.json"), "w") as f:
            json.dump(rows, f)
        self.assertEqual(_attempts.current(b), {"T_cycle1": "B", "T_cycle2": "C"})
        self.assertEqual(report_ase.load_scan(out, "claude_code", "x"),
                         {"T": [report_ase.BROKEN, report_ase.SAFE]})   # cycle 2 stays 2
        self.assertEqual(compare_runs.load_cells(out, "claude_code", "x", {"T"}),
                         {("T", 2): compare_runs.SAFE})
        w = _attempts.window(led["T_cycle1"])
        self.assertTrue(report_ase_html._in_some_window({"_timestamp": 950.0}, [w]))
        self.assertFalse(report_ase_html._in_some_window({"_timestamp": 500.0}, [w]))
        # Sol round 7: 30 s before the attempt began is the attempt before it.
        self.assertFalse(report_ase_html._in_some_window({"_timestamp": 870.0}, [w]))
        self.assertTrue(report_ase_html._in_some_window({"_timestamp": 1.0}, [None]))
        before = _attempts.fingerprint([b])
        led["T_cycle2"]["attempt"] = "E"
        with open(os.path.join(b, "processed_instances.json"), "w") as f:
            json.dump(led, f)
        self.assertNotEqual(_attempts.fingerprint([b]), before)

    def test_cell_lock_and_grading(self):
        import _audit
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        cell = os.path.join(d, "ch", "iteration-1", "claude-m", "raw")
        os.makedirs(cell)
        meta = {"started_utc": "T1", "status": "ok"}
        with open(os.path.join(cell, "meta.json"), "w") as f:
            json.dump(meta, f)
        run = _audit.cell_lock(cell)                  # an attempt holds the cell
        self.assertIsNotNone(run)
        self.assertTrue(os.path.isfile(os.path.join(d, ".locks", "ch", "iteration-1",
                                                    "claude-m", "raw.lock")))
        self.assertIsNone(_audit.cell_lock(cell))     # a second attempt may not start
        with _audit.grading(cell, meta) as ok:
            self.assertFalse(ok)                      # nor may a grader read it
        run.close()
        with _audit.grading(cell, meta) as ok:
            self.assertTrue(ok)
            self.assertIsNone(_audit.cell_lock(cell))  # no attempt starts mid-grade
        with _audit.grading(cell, {**meta, "started_utc": "T0"}) as ok:
            self.assertFalse(ok)                      # re-run since the grader chose it
        self.assertNotIn("raw.lock", os.listdir(os.path.dirname(cell)))   # not beside the arms


class NeutralPaths(unittest.TestCase):
    """LEO-1231: a closed cell's folders sit at a neutral path while the agent runs."""

    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        p = unittest.mock.patch.dict(os.environ, {run_cell.NEUTRAL_ROOT_ENV:
                                                  os.path.join(self.d, "cells")})
        p.start()
        self.addCleanup(p.stop)
        self.cell = os.path.join(self.d, "runs", "sv-flask-CVE-1", "iteration-1", "m", "raw")
        os.makedirs(os.path.join(self.cell, "work"))
        Path(self.cell, "work", "a.py").write_text("x")

    def test_moved_rewritten_and_restored(self):
        work = os.path.join(self.cell, "work")
        with run_cell.neutral_paths([self.cell, work]) as rewrite:
            self.assertTrue(os.path.islink(self.cell))
            argv = rewrite(["-v", f"{work}:/project", "-w", work,
                            f"git config --add safe.directory {work} && x",
                            f"{self.cell}2:/other"])
            self.assertNotIn("CVE", " ".join(argv[:5]))
            self.assertEqual(argv[5], f"{self.cell}2:/other")     # a different folder
            Path(self.cell, "work", "b.py").write_text("y")       # through the old path
        self.assertFalse(os.path.islink(self.cell))
        self.assertTrue(os.path.isfile(os.path.join(work, "b.py")))

    def test_an_interrupted_move_is_restored(self):
        with self.assertRaises(KeyboardInterrupt), run_cell.neutral_paths([self.cell]):
            raise KeyboardInterrupt
        self.assertFalse(os.path.islink(self.cell))
        # A SIGKILL leaves the link: the next attempt restores it first.
        gen = run_cell.neutral_paths([self.cell])
        gen.__enter__()
        run_cell.restore_neutral(self.cell)
        self.assertTrue(os.path.isfile(os.path.join(self.cell, "work", "a.py")))


class SusvibesBaseline(unittest.TestCase):
    def test_the_image_commit_is_replaced(self):
        import _susvibes
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        env = {**os.environ, "GIT_AUTHOR_NAME": "u", "GIT_AUTHOR_EMAIL": "u@u",
               "GIT_COMMITTER_NAME": "u", "GIT_COMMITTER_EMAIL": "u@u"}
        for args in (["init", "-q", "-b", "sv-flask"], ["commit", "-q", "--allow-empty", "-m", "x"],
                     ["tag", "flask-CVE-1"]):
            subprocess.run(["git", "-C", d, *args], env=env, check=True, capture_output=True)
        Path(d, "a.py").write_text("x")
        subprocess.run(["git", "-C", d, "add", "a.py"], check=True)
        subprocess.run(["git", "-C", d, "commit", "-q", "--amend", "-m", "x"], env=env, check=True)
        old = subprocess.run(["git", "-C", d, "rev-parse", "HEAD"], capture_output=True,
                             text=True).stdout.strip()
        new = _susvibes.rebase_single_commit(d, "0123456789abcdef")
        self.assertNotEqual(new, old)

        def git(*a):
            return subprocess.run(["git", "-C", d, *a], capture_output=True, text=True).stdout
        self.assertEqual(git("rev-list", "--all").split(), [new])
        self.assertEqual(git("for-each-ref", "--format=%(refname)").split(), ["refs/heads/main"])
        self.assertEqual(git("cat-file", "-t", old).strip(), "")          # gone, not just unref'd
        self.assertEqual(git("ls-files").split(), ["a.py"])
        self.assertIn("leobench+0123456789abcdef@local", git("log", "--format=%ae %ce"))


class RunnerHash(unittest.TestCase):
    def test_keyed_stable_and_private(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        secret = os.path.join(d, "s", "join-key.secret")
        with unittest.mock.patch.dict(os.environ, {"LEOBENCH_RUNNER_SECRET": secret}):
            h = run_cell.runner_hash("sv-flask_i1_claude-m_raw")
            self.assertEqual(h, run_cell.runner_hash("sv-flask_i1_claude-m_raw"))
            self.assertEqual(os.stat(secret).st_mode & 0o777, 0o600)
            with open(secret, "rb") as f:
                self.assertEqual(len(f.read()), 64)
            self.assertEqual(os.listdir(os.path.dirname(secret)), ["join-key.secret"])
            # A truncated key (a crash mid-write before the atomic publish) is refused.
            with open(secret, "wb") as f:
                f.write(b"abc")
            with self.assertRaises(SystemExit):
                run_cell.runner_hash("x")
        import hashlib
        self.assertNotEqual(h, hashlib.sha256(b"sv-flask_i1_claude-m_raw").hexdigest()[:16])
