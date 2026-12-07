"""LEO-1231: closed-task cells reach the model API and the LeoPrevent server only, and a cell
another model did the work in is not a result."""
import http.client
import os
import socket
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "harness"))
import _egress  # noqa: E402
import _usage  # noqa: E402
import run_cell  # noqa: E402


class Allowlist(unittest.TestCase):
    def test_claude_with_local_server(self):
        https, http = _egress.allowlist(
            "claude", {"LEOPREVENT_SERVER_URL": "http://host.docker.internal:8787"})
        self.assertEqual(https, ["anthropic.com", "claude.ai", "claude.com"])
        self.assertEqual(http, ["host.docker.internal:8787"])

    def test_codex_with_hosted_server(self):
        https, http = _egress.allowlist("codex", {"LEOPREVENT_SERVER_URL": "https://api.example.io"})
        self.assertEqual(https, ["api.example.io", "chatgpt.com", "openai.com"])
        self.assertEqual(http, [])

    def test_raw_cell_reaches_the_model_only(self):
        self.assertEqual(_egress.allowlist("claude", {}), (["anthropic.com", "claude.ai",
                                                            "claude.com"], []))

    def test_suffix_match_is_exact(self):
        self.assertTrue(_egress.host_allowed("api.anthropic.com", ("anthropic.com",)))
        self.assertTrue(_egress.host_allowed("anthropic.com.", ("anthropic.com",)))
        self.assertFalse(_egress.host_allowed("evilanthropic.com", ("anthropic.com",)))
        self.assertFalse(_egress.host_allowed("anthropic.com.evil.io", ("anthropic.com",)))

    def test_docker_args_close_the_network(self):
        args = _egress.docker_args("p")
        self.assertEqual(args[:2], ["--network", _egress.NETWORK])
        self.assertIn(f"HTTPS_PROXY=http://p:{_egress.PORT}", args)
        self.assertIn("NO_PROXY=localhost,127.0.0.1,::1", args)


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
        _egress.log = lambda **kv: None
        self.proxy = _serve(H)
        self.up_port = up_port

    def tearDown(self):
        _egress.log = self._log
        for s in (self.proxy, self.up):
            s.shutdown()
            s.server_close()

    def _get(self, url):
        c = http.client.HTTPConnection("127.0.0.1", self.proxy.server_address[1], timeout=10)
        c.request("GET", url)
        r = c.getresponse()
        return r.status, r.read()

    def test_allowed_http_target_is_forwarded(self):
        self.assertEqual(self._get(f"http://127.0.0.1:{self.up_port}/review"), (200, b"review ok"))

    def test_other_http_is_blocked(self):
        self.assertEqual(self._get("http://example.com/")[0], 403)
        self.assertEqual(self._get(f"http://127.0.0.1:{self.up_port + 1}/")[0], 403)

    def test_connect_outside_the_list_is_blocked(self):
        s = socket.create_connection(("127.0.0.1", self.proxy.server_address[1]), timeout=10)
        s.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        self.assertIn(b" 403 ", s.recv(200))
        s.close()

    def test_connect_to_an_allowed_host_on_another_port_is_blocked(self):
        s = socket.create_connection(("127.0.0.1", self.proxy.server_address[1]), timeout=10)
        s.sendall(b"CONNECT api.anthropic.com:22 HTTP/1.1\r\nHost: api.anthropic.com:22\r\n\r\n")
        self.assertIn(b" 403 ", s.recv(200))
        s.close()


def _usage_of(**models):
    return {"models": {m: {"messages": n} for m, n in models.items()}}


class ModelFallback(unittest.TestCase):
    def test_substitute_found(self):
        u = _usage_of(**{"claude-opus-5": 10, "claude-opus-4-8-20260901": 4,
                         "claude-haiku-4-5-20251001": 3})
        self.assertEqual(_usage.substitute_models(u, "claude", "claude-opus-5"),
                         ["claude-opus-4-8-20260901"])

    def test_dated_and_bracketed_ids_are_the_requested_model(self):
        u = _usage_of(**{"claude-opus-5-20261101": 10, "claude-opus-5[1m]": 1})
        self.assertEqual(_usage.substitute_models(u, "claude", "claude-opus-5"), [])

    def test_only_claude_with_a_full_id(self):
        u = _usage_of(**{"gpt-6": 3})
        self.assertEqual(_usage.substitute_models(u, "codex", "gpt-6-sol"), [])
        self.assertEqual(_usage.substitute_models(_usage_of(**{"claude-opus-4-8": 2}),
                                                  "claude", "opus"), [])
        self.assertEqual(_usage.substitute_models({"reason": "no log"}, "claude", "claude-opus-5"),
                         [])

    def test_a_fallback_cell_is_not_a_result(self):
        u = _usage_of(**{"claude-opus-5": 2, "claude-opus-4-8": 9})
        self.assertEqual(run_cell.final_status("claude", "claude-opus-5", 0, "done", "+x\n", None, u),
                         ("model-fallback", ["claude-opus-4-8"]))
        self.assertEqual(run_cell.final_status("claude", "claude-opus-5", 0, "done", "", None, u)[0],
                         "model-fallback")
        # A cell that already failed keeps its own status.
        self.assertEqual(run_cell.final_status("claude", "claude-opus-5", 1, "x", "", None, u)[0],
                         "agent-failed")
        self.assertEqual(run_cell.final_status("claude", "claude-opus-5", 0, "done", "+x\n", None,
                                               _usage_of(**{"claude-opus-5": 3})),
                         ("ok", []))


if __name__ == "__main__":
    unittest.main()
