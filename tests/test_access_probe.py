"""Offline tests for access_probe.py.

A loopback server stands in for the target. It identifies the caller by a
`who` cookie (the harness would set a real session cookie instead) and serves
two routes for the same resource:

  /vuln/plans/<id>/    returns the plan to ANY caller            (BOLA present)
  /safe/plans/<id>/    returns the plan only to its owner, else 403 (enforced)

Further routes reproduce the edge cases that used to give a wrong verdict:
server errors, soft "please log in" pages, compressed or escaped bodies, URL
echoes, truncation, flaky responses and public resources.

This lets us prove the deterministic bola_signal without running Open Inwoner.
Run from the repo root:  python -m pytest tests/ -q
"""

import gzip
import io
import json
import os
import sys
import unittest
from contextlib import contextmanager, redirect_stdout
from unittest import mock
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from pathlib import Path
from threading import Thread

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from access_probe import (
    AccessProbe, ProbeResult, bola_signal, confirm_target, main, parse_cookie_env,
    run_bola_case, session_from_cookies, validate_path,
)

# Resource 42 belongs to user-a. Its owner-only marker is a title string.
PLANS = {"42": {"owner": "user-a", "title": "Plan-OWNER-ONLY-42"}}
MARKER = PLANS["42"]["title"]
LOGIN = "/accounts/login/"
FLAKY = {"count": 0}


class Handler(BaseHTTPRequestHandler):
    def _who(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        return cookie["who"].value if "who" in cookie else "anonymous"

    def _send(self, code, body=b"", encoding=None, location=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if encoding:
            self.send_header("Content-Encoding", encoding)
        if location:
            self.send_header("Location", location)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _plan_page(self):
        return f"<html><body><h1>{MARKER}</h1></body></html>".encode()

    def do_GET(self):
        route = self.path.rstrip("/")
        who = self._who()
        owner = who == PLANS["42"]["owner"]
        if route == "/profile":
            if who in ("user-a", "user-b"):
                return self._send(200, f"<p>Signed in as {who}</p>".encode())
            return self._send(200, b"<p>Please log in</p>")
        if route == "/authn/plans/42":      # login required, ownership not checked
            if who == "anonymous":
                return self._send(302, location=LOGIN + "?next=/authn/plans/42/")
            return self._send(200, self._plan_page())
        if route == "/err/plans/42":        # non-owners get a server error page
            return self._send(200, self._plan_page()) if owner else self._send(500, b"<p>error</p>")
        if route == "/soft/plans/42":       # non-owners get a 200 page without the plan
            return self._send(200, self._plan_page() if owner else b"<p>Please log in</p>")
        if route.startswith("/echo/"):      # non-owners get a page that echoes the URL
            if owner:
                return self._send(200, self._plan_page())
            return self._send(200, f"<form action='{self.path}'>Not yours</form>".encode())
        if route == "/tail/plans/42":       # non-owners get the marker past the read cap
            if owner:
                return self._send(200, self._plan_page())
            return self._send(200, b"x" * (900 * 1024) + self._plan_page())
        if route == "/flaky/plans/42":      # non-owners see the plan on every other request
            if not owner:
                FLAKY["count"] += 1
                if FLAKY["count"] % 2 == 0:
                    return self._send(403, b"<p>forbidden</p>")
            return self._send(200, self._plan_page())
        if route == "/escaped":
            return self._send(200, b"<h1>Plan &amp; Co</h1>")
        if route == "/gzip-always":         # ignores Accept-Encoding
            return self._send(200, gzip.compress(self._plan_page()), encoding="gzip")
        if route == "/gzip-polite":         # compresses only when asked to
            if "gzip" in self.headers.get("Accept-Encoding", ""):
                return self._send(200, gzip.compress(self._plan_page()), encoding="gzip")
            return self._send(200, self._plan_page())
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


def build_probe(base_url, cross_cookie="user-b", **kwargs):
    return AccessProbe(
        sessions={
            "user-a": session_from_cookies({"who": "user-a"}),
            "user-b": session_from_cookies({"who": cross_cookie}),
        },
        base_url=base_url, **kwargs,
    )


IDENTITY = {"user-a": ("/profile/", "Signed in as user-a"),
            "user-b": ("/profile/", "Signed in as user-b")}


def run_case(path, *, cross_cookie="user-b", identity=None, denial_redirects=()):
    with target_server() as base, build_probe(base, cross_cookie=cross_cookie,
                                              identity_checks=identity or {}) as probe:
        return run_bola_case(probe, path=path, marker=MARKER, denial_redirects=denial_redirects)


class ValidationTests(unittest.TestCase):
    def test_paths_outside_scope_are_rejected_before_the_network(self):
        for bad in ("http://evil/", "//evil/x", "/../etc/passwd", "/a/../../b", "relative"):
            self.assertIsNotNone(validate_path(bad), bad)
        self.assertIsNone(validate_path("/plans/42/"))
        self.assertIsNone(validate_path("/plans/?id=42"))

    def test_blocked_prefixes(self):
        self.assertEqual(validate_path("/admin/users/"), "blocked_path")
        self.assertEqual(validate_path("/logout/"), "blocked_path")

    def test_encoded_and_case_variants_cannot_bypass_the_checks(self):
        self.assertEqual(validate_path("/%61dmin/"), "blocked_path")
        self.assertEqual(validate_path("/ADMIN/"), "blocked_path")
        self.assertEqual(validate_path("/%2e%2e/etc/passwd"), "bad_path")
        self.assertEqual(validate_path("/%2Fevil/x"), "bad_path")
        self.assertIsNone(validate_path("/plans/a%20b/"))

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

    def test_marker_that_is_part_of_the_request_is_refused(self):
        with target_server() as base, build_probe(base) as probe:
            for path in (f"/echo/{MARKER}/", f"/plans/?q={MARKER.lower()}", "/echo/Plan%2DOWNER-ONLY-42/"):
                result = probe.request({"session": "user-b", "path": path, "expect_marker": MARKER})
                self.assertEqual(result.error_category, "marker_in_request", path)
            self.assertEqual(probe._count, 0)

    def test_callers_session_dict_is_not_mutated(self):
        sessions = {"user-a": session_from_cookies({"who": "user-a"})}
        with AccessProbe(sessions) as probe:
            self.assertIn("anonymous", probe.sessions)
        self.assertNotIn("anonymous", sessions)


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

    def test_html_escaped_marker_still_matches(self):
        with target_server() as base, build_probe(base) as probe:
            result = probe.request({"session": "user-a", "path": "/escaped", "expect_marker": "Plan & Co"})
            self.assertTrue(result.marker_present)

    def test_identity_encoding_is_requested(self):
        with target_server() as base, build_probe(base) as probe:
            result = probe.request({"session": "user-a", "path": "/gzip-polite", "expect_marker": MARKER})
            self.assertEqual(result.status, "observed")
            self.assertTrue(result.marker_present)

    def test_compressed_body_is_refused_not_misread(self):
        with target_server() as base, build_probe(base) as probe:
            result = probe.request({"session": "user-a", "path": "/gzip-always", "expect_marker": MARKER})
            self.assertEqual(result.error_category, "encoded_response")
            self.assertEqual(result.content_encoding, "gzip")
            self.assertIsNone(result.marker_present)

    def test_log_keeps_a_hash_but_not_the_body(self):
        with target_server() as base, build_probe(base) as probe:
            result = probe.request({"session": "user-a", "path": "/safe/plans/42/", "expect_marker": MARKER})
            self.assertIn(MARKER, result.body_excerpt)
            entry = probe.log_json()[-1]
            self.assertIsNone(entry["body_excerpt"])
            self.assertEqual(len(entry["body_sha256"]), 64)
            self.assertEqual(entry["marker_present"], True)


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


class BolaCaseTests(unittest.TestCase):
    """Complete cases through run_bola_case: identity checks, repeat, anonymous."""

    def setUp(self):
        FLAKY["count"] = 0

    def assertVerdict(self, case, verdict, finding=None):
        self.assertEqual(case["bola_signal"]["verdict"], verdict, case["bola_signal"]["why"])
        self.assertEqual(case["bola_signal"]["finding"], finding)

    def test_public_resource_is_missing_authentication(self):
        self.assertVerdict(run_case("/vuln/plans/42/"), "exposed", "missing_authentication")

    def test_login_only_resource_is_missing_object_check(self):
        case = run_case("/authn/plans/42/", denial_redirects=(LOGIN,))
        self.assertVerdict(case, "exposed", "missing_object_check")
        self.assertEqual(case["anonymous"]["http_status"], 302)

    def test_unknown_anonymous_redirect_leaves_the_finding_unclassified(self):
        self.assertVerdict(run_case("/authn/plans/42/"), "exposed", "unclassified")

    def test_refusal_is_enforced(self):
        self.assertVerdict(run_case("/safe/plans/42/"), "enforced")

    def test_server_error_is_not_enforcement(self):
        self.assertVerdict(run_case("/err/plans/42/"), "inconclusive")

    def test_soft_page_without_identity_check_is_inconclusive(self):
        self.assertVerdict(run_case("/soft/plans/42/"), "inconclusive")

    def test_soft_page_from_a_confirmed_session_is_enforced(self):
        case = run_case("/soft/plans/42/", identity=IDENTITY)
        self.assertTrue(case["cross_live"])
        self.assertVerdict(case, "enforced")

    def test_expired_cross_session_is_inconclusive(self):
        case = run_case("/soft/plans/42/", cross_cookie="expired", identity=IDENTITY)
        self.assertFalse(case["cross_live"])
        self.assertVerdict(case, "inconclusive")

    def test_expired_owner_session_is_inconclusive(self):
        identity = {"user-a": ("/profile/", "Signed in as someone-else"), "user-b": IDENTITY["user-b"]}
        case = run_case("/vuln/plans/42/", identity=identity)
        self.assertFalse(case["owner_live"])
        self.assertVerdict(case, "inconclusive")

    def test_truncated_cross_response_is_inconclusive(self):
        case = run_case("/tail/plans/42/", identity=IDENTITY)
        self.assertTrue(case["cross_request"]["truncated"])
        self.assertVerdict(case, "inconclusive")

    def test_flaky_exposure_is_inconclusive(self):
        self.assertVerdict(run_case("/flaky/plans/42/"), "inconclusive")

    def test_marker_in_path_cannot_produce_exposed(self):
        case = run_case(f"/echo/{MARKER}/")
        self.assertEqual(case["control"]["error_category"], "marker_in_request")
        self.assertVerdict(case, "inconclusive")

    def test_case_record_has_no_body_excerpts(self):
        case = run_case("/vuln/plans/42/")
        for key in ("control", "cross_request", "cross_repeat", "anonymous"):
            self.assertIsNone(case[key]["body_excerpt"], key)
            self.assertIsNotNone(case[key]["body_sha256"], key)


class CliTests(unittest.TestCase):
    def test_cookie_env_is_required_and_parsed(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(SystemExit):
                parse_cookie_env("OWNER_COOKIE")
        with mock.patch.dict(os.environ, {"OWNER_COOKIE": "sessionid=abc; csrftoken=xyz"}):
            self.assertEqual(parse_cookie_env("OWNER_COOKIE"), {"sessionid": "abc", "csrftoken": "xyz"})
        with mock.patch.dict(os.environ, {"OWNER_COOKIE": "not a cookie"}):
            with self.assertRaises(SystemExit):
                parse_cookie_env("OWNER_COOKIE")

    def test_cli_runs_a_full_case_from_environment_cookies(self):
        env = {"OWNER_COOKIE": "who=user-a", "CROSS_COOKIE": "who=user-b",
               "OWNER_IDENTITY_MARKER": "Signed in as user-a",
               "CROSS_IDENTITY_MARKER": "Signed in as user-b"}
        with target_server() as base, mock.patch.dict(os.environ, env):
            out = io.StringIO()
            with redirect_stdout(out):
                main(["--base-url", base, "--path", "/safe/plans/42/", "--marker", MARKER,
                      "--identity-path", "/profile/"])
        report = json.loads(out.getvalue())
        self.assertEqual(report["bola_signal"]["verdict"], "enforced")
        self.assertEqual(report["identity_checks_used"], 3)
        self.assertNotIn("who=user-a", out.getvalue())
        for key in ("control", "cross_request", "cross_repeat", "anonymous"):
            self.assertIsNone(report[key]["body_excerpt"], key)

    def test_cli_rejects_a_marker_in_the_path(self):
        with mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["--path", f"/plans/{MARKER}/", "--marker", MARKER])


if __name__ == "__main__":
    unittest.main()
