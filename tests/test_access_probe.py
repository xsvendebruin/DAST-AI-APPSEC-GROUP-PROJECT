"""Offline tests for access_probe.py.

A loopback server stands in for the target. It identifies the caller by a
`who` cookie (the harness would set a real session cookie instead) and serves
two routes for the same resource:

  /vuln/plans/<id>/    returns the plan to ANY caller            (BOLA present)
  /safe/plans/<id>/    returns the plan only to its owner, else 403 (enforced)

This lets us prove the deterministic bola_signal without running Open Inwoner.
Run from the repo root:  python -m pytest tests/ -q
"""

import sys
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from pathlib import Path
from threading import Thread

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from access_probe import (
    AccessProbe, ProbeResult, bola_signal, confirm_target, session_from_cookies,
    validate_path,
)

# Resource 42 belongs to user-a. Its owner-only marker is a title string.
PLANS = {"42": {"owner": "user-a", "title": "Plan-OWNER-ONLY-42"}}


class Handler(BaseHTTPRequestHandler):
    def _who(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        return cookie["who"].value if "who" in cookie else "anonymous"

    def _send(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        route = self.path.rstrip("/")
        for prefix, enforce in (("/vuln/plans/42", False), ("/safe/plans/42", True)):
            if route == prefix:
                plan = PLANS["42"]
                if enforce and self._who() != plan["owner"]:
                    return self._send(403, b"<p>forbidden</p>")
                page = f"<html><body><h1>{plan['title']}</h1></body></html>".encode()
                return self._send(200, page)
        if route == "/big":
            return self._send(200, b"x" * (900 * 1024))  # exceeds MAX_READ_BYTES
        if route == "/go":
            self.send_response(302)
            self.send_header("Location", "/safe/plans/42/")
            self.end_headers()
            return
        self._send(404, b"<p>not found</p>")

    def log_message(self, *_):
        pass


@contextmanager
def target_server():
    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        thread.join()


def build_probe(base_url, **kwargs):
    return AccessProbe(
        sessions={
            "user-a": session_from_cookies({"who": "user-a"}),
            "user-b": session_from_cookies({"who": "user-b"}),
        },
        base_url=base_url, **kwargs,
    )


class ValidationTests(unittest.TestCase):
    def test_paths_outside_scope_are_rejected_before_the_network(self):
        for bad in ("http://evil/", "//evil/x", "/../etc/passwd", "/a/../../b", "relative"):
            self.assertIsNotNone(validate_path(bad), bad)
        self.assertIsNone(validate_path("/plans/42/"))
        self.assertIsNone(validate_path("/plans/?id=42"))

    def test_blocked_prefixes(self):
        self.assertEqual(validate_path("/admin/users/"), "blocked_path")
        self.assertEqual(validate_path("/logout/"), "blocked_path")

    def test_confirm_target_only_accepts_local_8000(self):
        self.assertTrue(confirm_target("http://127.0.0.1:8000/x"))
        self.assertFalse(confirm_target("http://127.0.0.1:9000/x"))
        self.assertFalse(confirm_target("https://127.0.0.1:8000/x"))
        self.assertFalse(confirm_target("http://10.0.0.1:8000/x"))
        self.assertFalse(confirm_target("http://user:pw@127.0.0.1:8000/x"))


class RefusalTests(unittest.TestCase):
    def test_unknown_session_and_bad_method_and_cap(self):
        with target_server() as base, build_probe(base, max_requests=1) as probe:
            self.assertEqual(probe.request({"session": "ghost", "path": "/vuln/plans/42/"}).error_category,
                             "unknown_session")
            # A write method is rejected at the schema boundary: the model cannot express it.
            self.assertEqual(probe.request({"session": "user-a", "path": "/vuln/plans/42/", "method": "POST"}).error_category,
                             "invalid_arguments")
            # First network request uses the single allowed slot.
            self.assertEqual(probe.request({"session": "user-a", "path": "/safe/plans/42/"}).status, "observed")
            self.assertEqual(probe.request({"session": "user-a", "path": "/safe/plans/42/"}).error_category,
                             "request_cap_reached")

    def test_refusals_do_not_consume_the_request_budget(self):
        with target_server() as base, build_probe(base, max_requests=1) as probe:
            probe.request({"session": "ghost", "path": "/x"})
            probe.request({"session": "user-a", "path": "/admin/"})
            self.assertEqual(probe._count, 0)


class ObservationTests(unittest.TestCase):
    def test_redirect_is_not_followed(self):
        with target_server() as base, build_probe(base) as probe:
            result = probe.request({"session": "user-a", "path": "/go"})
            self.assertEqual(result.http_status, 302)
            self.assertEqual(result.redirect_location, "/safe/plans/42/")
            self.assertIsNone(result.body_excerpt)

    def test_body_is_capped(self):
        with target_server() as base, build_probe(base) as probe:
            result = probe.request({"session": "user-a", "path": "/big"})
            self.assertTrue(result.truncated)
            self.assertLessEqual(result.content_length, 512 * 1024)

    def test_marker_is_reported_not_the_whole_page(self):
        with target_server() as base, build_probe(base) as probe:
            hit = probe.request({"session": "user-a", "path": "/safe/plans/42/",
                                 "expect_marker": "Plan-OWNER-ONLY-42"})
            self.assertTrue(hit.marker_present)
            self.assertIn("Plan-OWNER-ONLY-42", hit.marker_context)
            miss = probe.request({"session": "user-a", "path": "/safe/plans/42/",
                                  "expect_marker": "not-in-the-page"})
            self.assertFalse(miss.marker_present)


class BolaSignalTests(unittest.TestCase):
    def test_vulnerable_route_is_flagged_exposed(self):
        with target_server() as base, build_probe(base) as probe:
            control = probe.request({"session": "user-a", "path": "/vuln/plans/42/",
                                     "expect_marker": "Plan-OWNER-ONLY-42"})
            cross = probe.request({"session": "user-b", "path": "/vuln/plans/42/",
                                   "expect_marker": "Plan-OWNER-ONLY-42"})
            self.assertEqual(bola_signal(control, cross)["verdict"], "exposed")

    def test_secure_route_is_reported_enforced(self):
        with target_server() as base, build_probe(base) as probe:
            control = probe.request({"session": "user-a", "path": "/safe/plans/42/",
                                     "expect_marker": "Plan-OWNER-ONLY-42"})
            cross = probe.request({"session": "user-b", "path": "/safe/plans/42/",
                                   "expect_marker": "Plan-OWNER-ONLY-42"})
            signal = bola_signal(control, cross)
            self.assertEqual(signal["verdict"], "enforced")
            self.assertEqual(cross.http_status, 403)

    def test_broken_control_request_is_inconclusive(self):
        broken = ProbeResult(status="observed", session="user-a", method="GET",
                             path="/x", http_status=404, marker_present=False)
        cross = ProbeResult(status="observed", session="user-b", method="GET",
                           path="/x", http_status=200, marker_present=True)
        self.assertEqual(bola_signal(broken, cross)["verdict"], "inconclusive")


if __name__ == "__main__":
    unittest.main()
