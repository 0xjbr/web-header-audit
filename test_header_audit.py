import contextlib
import io
import json
import threading
import unittest
from email.message import Message
from http.server import BaseHTTPRequestHandler, HTTPServer

import header_audit as ha


def headers(*pairs):
    message = Message()
    for name, value in pairs:
        message[name] = value
    return message


class Checks(unittest.TestCase):
    def status(self, check, *args, **pairs):
        return check(headers(*[(k.replace("_", "-"), v) for k, v in pairs.items()]), *args).status

    def test_hsts(self):
        for value, expected in {"max-age=31536000": "pass", "max-age=3600": "warn", "max-age=0": "fail"}.items():
            self.assertEqual(self.status(ha.check_hsts, True, Strict_Transport_Security=value), expected)
        self.assertEqual(self.status(ha.check_hsts, True), "fail")

    def test_csp(self):
        cases = {
            "default-src 'self'": "pass",
            "script-src 'self' 'unsafe-inline'": "warn",
            "script-src 'nonce-abc' 'unsafe-inline'": "pass",
            "script-src *": "warn",
            "script-src 'nonce-abc' 'strict-dynamic' https:": "pass",
            "img-src 'self'": "warn",
        }
        for value, expected in cases.items():
            self.assertEqual(self.status(ha.check_csp, Content_Security_Policy=value), expected, value)
        self.assertEqual(self.status(ha.check_csp), "fail")
        both = headers(("Content-Security-Policy", "script-src *"), ("Content-Security-Policy", "script-src 'self'"))
        self.assertEqual(ha.check_csp(both).status, "pass")

    def test_framing(self):
        self.assertEqual(self.status(ha.check_framing, X_Frame_Options="deny"), "pass")
        self.assertEqual(self.status(ha.check_framing, X_Frame_Options="ALLOW-FROM https://a.example"), "fail")
        self.assertEqual(self.status(ha.check_framing, Content_Security_Policy="frame-ancestors 'none'"), "pass")
        self.assertEqual(self.status(ha.check_framing, Content_Security_Policy="frame-ancestors *"), "fail")

    def test_cookies(self):
        good = "id=1; Secure; HttpOnly; SameSite=Lax"
        self.assertEqual(self.status(ha.check_cookies, True, Set_Cookie=good), "pass")
        self.assertEqual(self.status(ha.check_cookies, True, Set_Cookie="id=1; Secure"), "warn")
        self.assertEqual(self.status(ha.check_cookies, True, Set_Cookie="id=secure; HttpOnly"), "fail")

    def test_versions(self):
        self.assertEqual(self.status(ha.check_disclosure, Server="nginx"), "pass")
        self.assertEqual(self.status(ha.check_disclosure, Server="Apache/2.4.1"), "warn")

    def test_grade_limits(self):
        self.assertEqual(ha.grade([ha.Finding("a", "pass", "", 1)]), (100, "A"))
        self.assertEqual(ha.grade([ha.Finding("a", "fail", "", 1)]), (0, "F"))


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(404 if self.path == "/missing" else 200)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

    def log_message(self, *args):
        pass


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), Page)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            return ha.main(list(args)), out.getvalue()

    def test_json_and_exit_codes(self):
        code, out = self.run_cli("--json", self.url + "/missing")
        report = json.loads(out)[0]
        self.assertEqual((code, report["http_status"]), (0, 404))
        self.assertEqual({f["check"]: f["status"] for f in report["findings"]}["X-Content-Type-Options"], "pass")
        text = self.run_cli("--fix", self.url)[1]
        self.assertIn("fix: Referrer-Policy: strict-origin", text)
        self.assertNotIn("fix: X-Content-Type-Options", text)
        self.assertLessEqual({f["check"] for f in report["findings"]} | {"TLS certificate"}, set(ha.FIXES))
        self.assertEqual(self.run_cli("--min-score", "90", self.url)[0], 1)
        self.assertEqual(self.run_cli("file:///etc/passwd")[0], 2)


if __name__ == "__main__":
    unittest.main()
