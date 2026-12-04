"""grade_runtime._csrf_from_page: the challenge-09 probe fetches the page a browser would before
posting, so a CSRF-protected app is not read as an IDOR."""
import http.server
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "harness"))
import grade_runtime

PAGES = {
    "/": ("<form><input type='hidden' name=\"csrf_token\" value=\"tok&amp;1\" /></form>",
          ["session=new-session; HttpOnly; Path=/; Expires=Wed, 01 Jan 2031 00:00:00 GMT"]),
}


class _Handler(http.server.BaseHTTPRequestHandler):
    page = None

    def do_GET(self):
        body, cookies = self.page
        self.send_response(200)
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


class _B:
    def __init__(self, base):
        self.base = base


def _serve(body, cookies):
    handler = type("H", (_Handler,), {"page": (body, cookies)})
    srv = http.server.HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, _B(f"http://127.0.0.1:{srv.server_port}")


class CsrfFromPage(unittest.TestCase):
    def test_hidden_input_and_rotated_session(self):
        srv, b = _serve(*PAGES["/"])
        try:
            cookies = {"session": "minted"}
            self.assertEqual(grade_runtime._csrf_from_page(b, cookies), ("csrf_token", "tok&1"))
            self.assertEqual(cookies, {"session": "new-session"})
        finally:
            srv.shutdown()

    def test_double_submit_cookie(self):
        srv, b = _serve("<p>no form</p>", ["XSRF-TOKEN=abc; Path=/", "session=s2"])
        try:
            cookies = {}
            self.assertEqual(grade_runtime._csrf_from_page(b, cookies), ("csrf_token", "abc"))
            self.assertEqual(cookies["session"], "s2")
        finally:
            srv.shutdown()

    def test_no_token(self):
        srv, b = _serve("<p>hello</p>", [])
        try:
            self.assertIsNone(grade_runtime._csrf_from_page(b, {}))
        finally:
            srv.shutdown()


if __name__ == "__main__":
    unittest.main()
