"""Tests of the frproxy client against a local HTTP server.

The server answers with the example responses of the API documentation
(https://frproxy.com/api-documentation) and records what it received.
"""

import base64
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import frproxy  # noqa: E402
from frproxy import Client, FRProxyError  # noqa: E402

ROTATE = {
    "success": True,
    "status": "rotation started — 轮换已启动 — ротация запущена",
    "wait_sec": 10,
    "retry_after": 30,
}
ROTATE_ESSENTIAL = {
    "success": True,
    "status": "new ip assigned — 已分配新 IP — назначен новый IP",
    "ip": "203.0.113.42",
    "wait_sec": 0,
    "retry_after": 3600,
}
SMS = [
    {
        "Index": "3",
        "Phone": "+33612345678",
        "Content": "Your verification code is 481920",
        "Date": "2026-10-27 14:05:12",
    }
]

# (method, path) -> (status, body, extra headers). Credentials are USER / PASS,
# or wg12 / TOKEN on the WireGuard route.
ROUTES = {
    ("POST", "/api/v1/rotate"): (200, ROTATE, {}),
    ("GET", "/api/v1/rotate"): (200, ROTATE, {}),
    ("GET", "/apix/15002/a1b2c3d4e5f6"): (200, ROTATE, {}),
    ("POST", "/apix/15002/a1b2c3d4e5f6"): (200, ROTATE, {}),
    ("POST", "/api/v1/reboot"): (200, {"status": "ok"}, {}),
    ("GET", "/api/v1/sms"): (200, SMS, {}),
    ("POST", "/api/v1/spoof"): (200, {"status": "ok", "os": "windows"}, {}),
    ("GET", "/api/v1/wg-rotate"): (200, ROTATE, {}),
    ("POST", "/api/v1/wg-rotate"): (200, ROTATE, {}),
}


class Handler(BaseHTTPRequestHandler):
    # Set by each test: overrides ROUTES for the next request.
    override = None
    seen = []

    def log_message(self, *args):
        pass

    def _serve(self):
        path = self.path.split("?")[0]
        Handler.seen.append(
            {
                "method": self.command,
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "user_agent": self.headers.get("User-Agent"),
            }
        )
        answer = Handler.override or ROUTES.get((self.command, path))
        if answer is None:
            answer = (404, {"error": "not found"}, {})
        status, body, headers = answer
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = _serve


def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


class ClientTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        Handler.override = None
        Handler.seen = []
        self.client = Client("USER", "PASS", base_url=self.base, timeout=5)

    def last(self):
        return Handler.seen[-1]

    # --- routes -----------------------------------------------------------

    def test_rotate_posts_with_basic_auth(self):
        self.assertEqual(self.client.rotate(), ROTATE)
        seen = self.last()
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["path"], "/api/v1/rotate")
        self.assertEqual(seen["authorization"], basic("USER", "PASS"))
        self.assertTrue(seen["user_agent"].startswith("frproxy-python/"))

    def test_rotate_get(self):
        self.assertEqual(self.client.rotate(method="GET"), ROTATE)
        self.assertEqual(self.last()["method"], "GET")

    def test_rotate_rejects_other_methods(self):
        with self.assertRaises(ValueError):
            self.client.rotate(method="PUT")

    def test_rotate_essential_returns_ip(self):
        Handler.override = (200, ROTATE_ESSENTIAL, {})
        result = self.client.rotate()
        self.assertEqual(result["ip"], "203.0.113.42")
        self.assertEqual(result["wait_sec"], 0)

    def test_rotate_202_is_not_an_error(self):
        body = {"success": True, "status": "new ip in progress", "wait_sec": 5, "retry_after": 3600}
        Handler.override = (202, body, {})
        self.assertEqual(self.client.rotate(), body)

    def test_rotate_by_link_sends_no_credentials(self):
        anonymous = Client(base_url=self.base, timeout=5)
        self.assertEqual(anonymous.rotate_by_link(15002, "a1b2c3d4e5f6"), ROTATE)
        seen = self.last()
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["path"], "/apix/15002/a1b2c3d4e5f6")
        self.assertIsNone(seen["authorization"])

    def test_rotate_by_link_get_and_no_credentials_even_if_set(self):
        self.client.rotate_by_link(15002, "a1b2c3d4e5f6", method="GET")
        seen = self.last()
        self.assertEqual(seen["method"], "GET")
        self.assertIsNone(seen["authorization"])

    def test_rotate_by_link_quotes_the_token(self):
        Handler.override = (200, ROTATE, {})
        self.client.rotate_by_link(15002, "a/b c")
        self.assertEqual(self.last()["path"], "/apix/15002/a%2Fb%20c")

    def test_reboot(self):
        self.assertEqual(self.client.reboot(), {"status": "ok"})
        seen = self.last()
        self.assertEqual((seen["method"], seen["path"]), ("POST", "/api/v1/reboot"))
        self.assertEqual(seen["authorization"], basic("USER", "PASS"))

    def test_reboot_pending(self):
        body = {"status": "pending", "message": "restart in progress"}
        Handler.override = (202, body, {})
        self.assertEqual(self.client.reboot(), body)

    def test_sms_returns_the_list(self):
        result = self.client.sms()
        self.assertEqual(result, SMS)
        self.assertEqual(result[0]["Content"], "Your verification code is 481920")
        seen = self.last()
        self.assertEqual((seen["method"], seen["path"]), ("GET", "/api/v1/sms"))

    def test_sms_empty_list(self):
        Handler.override = (200, [], {})
        self.assertEqual(self.client.sms(), [])

    def test_spoof(self):
        self.assertEqual(self.client.spoof("windows"), {"status": "ok", "os": "windows"})
        seen = self.last()
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["path"], "/api/v1/spoof?os=windows")

    def test_spoof_empty_removes_the_fingerprint(self):
        Handler.override = (200, {"status": "ok", "os": ""}, {})
        self.assertEqual(self.client.spoof(), {"status": "ok", "os": ""})
        self.assertEqual(self.last()["path"], "/api/v1/spoof?os=")

    def test_wg_rotate_uses_tunnel_credentials(self):
        tunnel = Client("wg12", "TOKEN", base_url=self.base, timeout=5)
        self.assertEqual(tunnel.wg_rotate(), ROTATE)
        seen = self.last()
        self.assertEqual((seen["method"], seen["path"]), ("POST", "/api/v1/wg-rotate"))
        self.assertEqual(seen["authorization"], basic("wg12", "TOKEN"))

    def test_wg_rotate_get(self):
        self.client.wg_rotate(method="GET")
        self.assertEqual(self.last()["method"], "GET")

    # --- configuration ----------------------------------------------------

    def test_base_url_trailing_slash(self):
        client = Client("USER", "PASS", base_url=self.base + "/", timeout=5)
        client.reboot()
        self.assertEqual(self.last()["path"], "/api/v1/reboot")

    def test_default_base_url(self):
        self.assertEqual(Client("U", "P").base_url, "https://frproxy.com")

    def test_credentials_required_on_authenticated_routes(self):
        for call in ("rotate", "reboot", "sms", "wg_rotate"):
            with self.subTest(call=call):
                with self.assertRaises(ValueError):
                    getattr(Client(base_url=self.base), call)()
        with self.assertRaises(ValueError):
            Client(base_url=self.base).spoof("linux")
        self.assertEqual(Handler.seen, [])

    def test_special_characters_in_credentials(self):
        client = Client("us:er", "p@ss:wé", base_url=self.base, timeout=5)
        client.sms()
        self.assertEqual(self.last()["authorization"], basic("us:er", "p@ss:wé"))

    # --- errors -----------------------------------------------------------

    def assertError(self, status, body, headers=None, message=None):
        Handler.override = (status, body, headers or {})
        with self.assertRaises(FRProxyError) as caught:
            self.client.rotate()
        self.assertEqual(caught.exception.status, status)
        if message is not None:
            self.assertEqual(caught.exception.message, message)
        return caught.exception

    def test_error_codes_of_the_documentation(self):
        for status in (400, 401, 403, 404, 405, 409, 422, 502):
            with self.subTest(status=status):
                err = self.assertError(status, {"error": "refused"}, message="refused")
                self.assertIsNone(err.retry_after)
                self.assertIn(str(status), str(err))

    def test_429_carries_retry_after(self):
        err = self.assertError(429, {"error": "too early"}, {"Retry-After": "42"})
        self.assertEqual(err.retry_after, 42)

    def test_429_without_header(self):
        self.assertIsNone(self.assertError(429, {"error": "too early"}).retry_after)

    def test_error_body_that_is_not_json(self):
        err = self.assertError(502, b"<html>Bad gateway</html>")
        self.assertEqual(err.status, 502)
        self.assertIn("Bad gateway", err.message)

    def test_error_with_empty_body(self):
        err = self.assertError(502, b"")
        self.assertEqual(err.status, 502)
        self.assertTrue(err.message)

    def test_success_with_invalid_json(self):
        Handler.override = (200, b"not json", {})
        with self.assertRaises(FRProxyError) as caught:
            self.client.rotate()
        self.assertEqual(caught.exception.status, 200)

    def test_unreachable_server_raises_frproxy_error(self):
        client = Client("USER", "PASS", base_url="http://127.0.0.1:1", timeout=2)
        with self.assertRaises(FRProxyError) as caught:
            client.rotate()
        self.assertIsNone(caught.exception.status)

    def test_error_is_an_exception_with_status_and_message(self):
        err = FRProxyError(429, "too early", retry_after=7)
        self.assertIsInstance(err, Exception)
        self.assertEqual((err.status, err.message, err.retry_after), (429, "too early", 7))

    def test_version(self):
        self.assertRegex(frproxy.__version__, r"^\d+\.\d+\.\d+$")


if __name__ == "__main__":
    unittest.main()
