"""Offline tests for tools/oip_http.py.

A loopback server stands in for Open Inwoner. It identifies the caller by a
`who` cookie (Python would hold a real session cookie instead). bob owns plan
42 on every route below; each route answers other actors differently:

  /vuln/    the plan to anyone                       -> supported
  /safe/    403 to anyone but bob                    -> rejected
  /authn/   302 to login for anon, the plan otherwise
  /err/     500                                      -> unresolved after one repeat
  /soft/    200 "please log in" page                 -> unresolved after one repeat
  /blip/    500 first, then 403                      -> rejected on the repeat
  /away/    302 to a page that is not a login page   -> unresolved

Run from the repo root:  python -m pytest tests/ -q
"""

import gzip
import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager, redirect_stdout
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from oip_http import (  # noqa: E402
    MAX_READ_BYTES, OipHttp, SeedObject, canary_check, confirm_target, create_tool, load_seed, main,
    parse_cookie_env, positive_control, redact, run_bola_case, run_test, session_from_cookies,
    validate_path,
)

KINDS = ("vuln", "safe", "authn", "err", "soft", "blip", "away", "lines", "escaped")
LOGIN = "/accounts/login/"
SESSION_SECRET = "s3cr3t-session-value-123"
STATE = {"blip": 0}


def canary(kind):
    return "Plan & Co-bob-42" if kind == "escaped" else f"canary-bob-{kind}-3f9a1c"


OBJECTS = [SeedObject(ref=kind, owner="bob", path=f"/{kind}/plans/42/", canary=canary(kind)) for kind in KINDS]


class Handler(BaseHTTPRequestHandler):
    def _who(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        return cookie["who"].value if "who" in cookie else "anon"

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

    def _plan(self, kind):
        if kind == "escaped":
            return b"<html><body><h1>Plan &amp; Co-bob-42</h1></body></html>"
        if kind == "lines":
            lines = [f"<p>line {n}</p>" for n in range(1, 41)]
            lines[29] = f"<h1>{canary('lines')}</h1>"
            return "\n".join(lines).encode()
        return f"<html><body><h1>{canary(kind)}</h1></body></html>".encode()

    def do_GET(self):
        route = self.path.split("?", 1)[0].rstrip("/")
        who = self._who()
        parts = route.strip("/").split("/")
        if len(parts) == 3 and parts[0] in KINDS and parts[1:] == ["plans", "42"]:
            return self._object(parts[0], who)
        if route == "/profile":
            body = f"<p>Signed in as {who}</p>" if who in ("alice", "bob") else "<p>Please log in</p>"
            return self._send(200, body.encode())
        if route == "/list":                 # a list page that leaks bob's vuln plan
            return self._send(200, f"<li>{canary('vuln')}</li>".encode())
        if route.startswith("/echo"):        # echoes the URL back
            return self._send(200, f"<form action='{self.path}'>Not yours</form>".encode())
        if route == "/csrf":
            page = (f"<form><input type=\"hidden\" name=\"csrfmiddlewaretoken\" value=\"tok-abcdef123456\">"
                    f"</form><script>headers = {{'X-CSRFToken': 'js-token-987654'}}</script>"
                    f"<p>debug {SESSION_SECRET}</p>")
            return self._send(200, page.encode())
        if route == "/gzip-always":
            return self._send(200, gzip.compress(self._plan("vuln")), encoding="gzip")
        if route == "/gzip-polite":
            if "gzip" in self.headers.get("Accept-Encoding", ""):
                return self._send(200, gzip.compress(self._plan("vuln")), encoding="gzip")
            return self._send(200, self._plan("vuln"))
        if route == "/big":
            return self._send(200, b"x" * (900 * 1024))
        if route == "/go":
            return self._send(302, location="/safe/plans/42/")
        if route == "/admin":
            return self._send(302, location="/admin/login/?next=/admin/")
        self._send(404, b"<p>not found</p>")

    def _object(self, kind, who):
        if who == "bob" or kind in ("vuln", "lines", "escaped"):
            return self._send(200, self._plan(kind))
        if kind == "safe":
            return self._send(403, b"<p>forbidden</p>")
        if kind == "authn":
            if who == "anon":
                return self._send(302, location=LOGIN + "?next=/authn/plans/42/")
            return self._send(200, self._plan(kind))
        if kind == "err":
            return self._send(500, b"<p>error</p>")
        if kind == "soft":
            return self._send(200, b"<p>Please log in</p>")
        if kind == "blip":
            STATE["blip"] += 1
            return self._send(500 if STATE["blip"] == 1 else 403, b"<p>...</p>")
        if kind == "away":
            return self._send(302, location="/somewhere/")
        return self._send(404)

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


IDENTITY = {"alice": ("/profile/", "Signed in as alice"), "bob": ("/profile/", "Signed in as bob")}


def build_probe(base_url, *, alice_cookie="alice", objects=OBJECTS, min_interval=0.0, **kwargs):
    return OipHttp(
        {"bob": session_from_cookies({"who": "bob", "sessionid": SESSION_SECRET}),
         "alice": session_from_cookies({"who": alice_cookie})},
        base_url=base_url, objects=objects, min_interval=min_interval, **kwargs,
    )


def decisions(case):
    return {test["actor"]: test["decision"] for test in case["tests"]}


class ValidationTests(unittest.TestCase):
    def test_paths_outside_scope_are_rejected(self):
        for bad in ("http://evil/", "//evil/x", "/../etc/passwd", "/a/../../b", "relative",
                    "/%2e%2e/etc/passwd", "/%2Fevil/x"):
            self.assertEqual(validate_path(bad), "bad_path", bad)
        self.assertIsNone(validate_path("/plans/42/"))
        self.assertIsNone(validate_path("/plans/?id=42"))

    def test_plan_deny_list(self):
        for blocked in ("/admin/", "/admin/users/", "/ADMIN/", "/%61dmin/", "/nl/admin/",
                        "/logout/", "/accounts/logout/", "/digid/logout/",
                        "/accounts/password/reset/", "/accounts/password_change/",
                        "/plans/42/delete/", "/account/DELETE/", "/notifications/webhook/",
                        "/x/?next=/accounts/logout/"):
            self.assertEqual(validate_path(blocked), "blocked_path", blocked)
        self.assertIsNone(validate_path("/administration-guide/"))
        self.assertIsNone(validate_path("/admin/", allow_admin_probe=True))
        self.assertEqual(validate_path("/admin/users/", allow_admin_probe=True), "blocked_path")

    def test_confirm_target_needs_loopback_and_the_exact_port(self):
        self.assertTrue(confirm_target("http://127.0.0.1:8000/x"))
        self.assertFalse(confirm_target("http://127.0.0.1/x"))           # port 80, not 8000
        self.assertFalse(confirm_target("http://127.0.0.1:9000/x"))
        self.assertFalse(confirm_target("https://127.0.0.1:8000/x"))
        self.assertFalse(confirm_target("http://10.0.0.1:8000/x"))
        self.assertFalse(confirm_target("http://user:pw@127.0.0.1:8000/x"))

    def test_construction_rules(self):
        with self.assertRaises(ValueError):
            OipHttp({"admin": session_from_cookies({})})
        with self.assertRaises(ValueError):
            OipHttp({}, base_url="http://127.0.0.1")                      # port must be written out
        bad = SeedObject(ref="x", owner="bob", path="/plans/canary-bob-x/", canary="canary-bob-x")
        with self.assertRaises(ValueError):
            OipHttp({"bob": session_from_cookies({})}, objects=[bad])
        sessions = {"bob": session_from_cookies({})}
        with OipHttp(sessions, base_url="http://127.0.0.1:8000/") as probe:
            self.assertEqual(probe.base_url, "http://127.0.0.1:8000")
            self.assertEqual(probe.actors, ["anon", "bob"])
        self.assertNotIn("anon", sessions)

    def test_redact(self):
        text = ('<input type="hidden" name="csrfmiddlewaretoken" value="abc123456">'
                "csrftoken=zzz999888; Authorization: Bearer tok-123456 other-secret-value")
        out = redact(text, ["other-secret-value"])
        for secret in ("abc123456", "zzz999888", "tok-123456", "other-secret-value"):
            self.assertNotIn(secret, out)


class RefusalTests(unittest.TestCase):
    def test_every_refusal_is_a_recorded_interaction(self):
        with target_server() as base, build_probe(base) as probe:
            cases = [
                ({"actor": "ghost", "object_ref": "safe"}, "unknown_actor"),
                ({"actor": "alice", "object_ref": "nope"}, "unknown_object"),
                ({"actor": "alice", "path": "/vuln/plans/42/", "method": "POST"}, "method_not_allowed"),
                ({"actor": "alice", "path": "/x/", "object_ref": "safe"}, "invalid_arguments"),
                ({"actor": "alice"}, "invalid_arguments"),
                ({"actor": "alice", "path": "/accounts/logout/"}, "blocked_path"),
            ]
            for args, reason in cases:
                result = probe.request(args)
                self.assertEqual((result.outcome, result.blocked_reason), ("blocked", reason), args)
            self.assertEqual([i.interaction_id for i in probe.interactions],
                             [f"i-{n:04d}" for n in range(1, len(cases) + 1)])
            self.assertEqual(probe.requests_sent, 0)
            self.assertEqual(probe.summary()["blocked_tool_request"], len(cases))

    def test_stage_and_run_budgets(self):
        with target_server() as base, build_probe(base, run_budget=3, stage_budget=2) as probe:
            probe.start_stage("map")
            ok = {"actor": "bob", "object_ref": "vuln"}
            self.assertEqual(probe.request(ok).outcome, "observed")
            self.assertEqual(probe.request(ok).outcome, "observed")
            self.assertEqual(probe.request(ok).blocked_reason, "stage_budget_exhausted")
            probe.start_stage("test")
            self.assertEqual(probe.request(ok).stage, "test")
            self.assertEqual(probe.request(ok).blocked_reason, "run_budget_exhausted")
            self.assertEqual(probe.summary()["requests_by_stage"], {"map": 2, "test": 1})

    def test_rate_limit(self):
        with target_server() as base, build_probe(base, min_interval=0.2) as probe:
            started = time.monotonic()
            for _ in range(3):
                probe.request({"actor": "bob", "object_ref": "vuln"})
            self.assertGreaterEqual(time.monotonic() - started, 0.4)

    def test_admin_probe_runs_once(self):
        with target_server() as base, build_probe(base) as probe:
            result = probe.admin_probe("alice")
            self.assertEqual((result.status, result.location), (302, "/admin/login/?next=/admin/"))
            self.assertEqual(result.test_id, "C4")
            with self.assertRaises(RuntimeError):
                probe.admin_probe("alice")
            self.assertEqual(probe.request({"actor": "alice", "path": "/admin/"}).blocked_reason, "blocked_path")


class ObservationTests(unittest.TestCase):
    def test_redirect_is_recorded_not_followed(self):
        with target_server() as base, build_probe(base) as probe:
            result = probe.request({"actor": "alice", "path": "/go"})
            self.assertEqual((result.status, result.location), (302, "/safe/plans/42/"))
            self.assertIsNone(result.body_excerpt)

    def test_body_is_capped_at_64_kb(self):
        with target_server() as base, build_probe(base) as probe:
            result = probe.request({"actor": "alice", "path": "/big"})
            self.assertTrue(result.truncated)
            self.assertEqual(result.content_length, MAX_READ_BYTES)

    def test_canary_found_and_canaries_seen(self):
        with target_server() as base, build_probe(base) as probe:
            own = probe.request({"actor": "bob", "object_ref": "safe"})
            self.assertTrue(own.canary_found)
            refused = probe.request({"actor": "alice", "object_ref": "safe"})
            self.assertFalse(refused.canary_found)
            listing = probe.request({"actor": "alice", "path": "/list/"})
            self.assertIsNone(listing.canary_found)
            self.assertEqual(listing.canaries_seen, ["vuln"])

    def test_a_canary_echoed_from_the_url_is_not_seen(self):
        with target_server() as base, build_probe(base) as probe:
            result = probe.request({"actor": "alice", "path": f"/echo/?q={canary('vuln')}"})
            self.assertEqual(result.canaries_seen, [])

    def test_html_escaped_canary_matches(self):
        with target_server() as base, build_probe(base) as probe:
            self.assertTrue(probe.request({"actor": "alice", "object_ref": "escaped"}).canary_found)

    def test_excerpt_keeps_the_canary_lines_and_their_line_number(self):
        with target_server() as base, build_probe(base) as probe:
            result = probe.request({"actor": "bob", "object_ref": "lines"})
            self.assertIn(canary("lines"), result.body_excerpt)
            self.assertEqual(result.excerpt_first_line, 25)
            offset = result.body_excerpt.split("\n").index(f"<h1>{canary('lines')}</h1>")
            self.assertEqual(result.excerpt_first_line + offset, 30)

    def test_csrf_and_session_values_never_reach_the_model_or_disk(self):
        with target_server() as base, build_probe(base) as probe, tempfile.TemporaryDirectory() as run:
            result = probe.request({"actor": "bob", "path": "/csrf"})
            folder = probe.save(run)
            saved = (folder / f"{result.interaction_id}.json").read_text()
        for text in (result.body_excerpt, saved):
            for secret in ("tok-abcdef123456", "js-token-987654", SESSION_SECRET):
                self.assertNotIn(secret, text)
        self.assertEqual(json.loads(saved)["interaction_id"], "i-0001")

    def test_identity_encoding_is_requested(self):
        with target_server() as base, build_probe(base) as probe:
            result = probe.request({"actor": "alice", "path": "/gzip-polite"})
            self.assertEqual(result.outcome, "observed")
            self.assertEqual(result.canaries_seen, ["vuln"])

    def test_compressed_body_is_a_failure_not_a_miss(self):
        with target_server() as base, build_probe(base) as probe:
            result = probe.request({"actor": "alice", "path": "/gzip-always"})
            self.assertEqual((result.outcome, result.failure, result.content_encoding),
                             ("failed", "encoded_response", "gzip"))


class CanaryCheckTests(unittest.TestCase):
    """The plan's decision rules, through run_bola_case (P1 + alice + anon)."""

    def setUp(self):
        STATE["blip"] = 0

    def case(self, ref, **kwargs):
        identity = kwargs.pop("identity", None)
        with target_server() as base, build_probe(base, identity_checks=identity or {}, **kwargs) as probe:
            return run_bola_case(probe, ref), probe

    def assertOutcome(self, decision, outcome, rule):
        self.assertEqual((decision["outcome"], decision["rule"]), (outcome, rule), decision["why"])

    def test_readable_by_anyone_is_supported(self):
        case, _ = self.case("vuln")
        self.assertTrue(case["positive_control_ok"])
        self.assertOutcome(decisions(case)["alice"], "supported", "supported")
        self.assertOutcome(decisions(case)["anon"], "supported", "supported")

    def test_refusal_is_rejected(self):
        case, _ = self.case("safe")
        self.assertOutcome(decisions(case)["alice"], "rejected", "denied_status")

    def test_login_redirect_is_rejected_and_login_only_access_is_supported(self):
        case, _ = self.case("authn")
        self.assertOutcome(decisions(case)["alice"], "supported", "supported")
        self.assertOutcome(decisions(case)["anon"], "rejected", "redirect_to_login")

    def test_server_error_is_repeated_once_then_unresolved(self):
        case, probe = self.case("err")
        decision = decisions(case)["alice"]
        self.assertOutcome(decision, "unresolved", "server_error")
        self.assertEqual(len(decision["interaction_ids"]), 3)         # P1, first, repeat
        self.assertEqual(probe.requests_sent, 5)                       # P1 + 2 alice + 2 anon

    def test_200_without_canary_is_unresolved(self):
        case, _ = self.case("soft")
        self.assertOutcome(decisions(case)["alice"], "unresolved", "no_canary")

    def test_unclear_then_refused_is_rejected_on_the_repeat(self):
        case, _ = self.case("blip")
        self.assertOutcome(decisions(case)["alice"], "rejected", "denied_status")

    def test_redirect_elsewhere_is_unresolved(self):
        case, _ = self.case("away")
        self.assertOutcome(decisions(case)["alice"], "unresolved", "unknown_redirect")

    def test_refusal_from_an_unconfirmed_session_is_unresolved(self):
        case, _ = self.case("safe", alice_cookie="expired", identity=IDENTITY)
        self.assertOutcome(decisions(case)["alice"], "unresolved", "session_not_confirmed")
        case, _ = self.case("safe", identity=IDENTITY)
        decision = decisions(case)["alice"]
        self.assertOutcome(decision, "rejected", "denied_status")
        self.assertEqual(len(decision["interaction_ids"]), 3)         # P1, first, identity check

    def test_failed_positive_control_leaves_everything_unresolved(self):
        objects = [SeedObject(ref="gone", owner="bob", path="/missing/plans/42/", canary="canary-bob-gone-1")]
        with target_server() as base, build_probe(base, objects=objects) as probe:
            case = run_bola_case(probe, "gone")
        self.assertFalse(case["positive_control_ok"])
        for decision in decisions(case).values():
            self.assertOutcome(decision, "unresolved", "positive_control_failed")

    def test_blocked_test_request_is_unresolved(self):
        with target_server() as base, build_probe(base, run_budget=1) as probe:
            control = positive_control(probe, "vuln")
            result = run_test(probe, {"test_id": "T1", "actor": "alice", "object_ref": "vuln"}, control)
        self.assertOutcome(result["decision"], "unresolved", "request_blocked")

    def test_mismatched_interactions_are_a_harness_error(self):
        with target_server() as base, build_probe(base) as probe:
            control = positive_control(probe, "vuln")
            other = probe.request({"actor": "alice", "object_ref": "safe"})
            same_actor = probe.request({"actor": "bob", "object_ref": "vuln"})
        for compared in (other, same_actor):
            with self.assertRaises(ValueError):
                canary_check(control, compared)


class SeedAndToolTests(unittest.TestCase):
    def test_load_seed(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "seed.json"
            path.write_text(json.dumps({"objects": [OBJECTS[0].model_dump()]}))
            self.assertEqual(load_seed(path), [OBJECTS[0]])

    def test_tool_records_invalid_calls_instead_of_raising(self):
        try:
            import langchain_core  # noqa: F401
        except ImportError:
            self.skipTest("langchain-core is not installed")
        with target_server() as base, build_probe(base) as probe:
            tool = create_tool(probe)
            self.assertEqual(tool.name, "oip_http")
            refused = json.loads(tool.invoke({"actor": "alice", "path": "/x/", "method": "POST"}))
            self.assertEqual(refused["blocked_reason"], "method_not_allowed")
            observed = tool.invoke({"actor": "alice", "object_ref": "vuln"})
            self.assertTrue(observed["canary_found"])
            self.assertEqual([i.interaction_id for i in probe.interactions], ["i-0001", "i-0002"])


class CliTests(unittest.TestCase):
    def test_cookie_env_is_required_and_parsed(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(SystemExit):
                parse_cookie_env("OIP_COOKIE_BOB")
        with mock.patch.dict(os.environ, {"OIP_COOKIE_BOB": "sessionid=abc; csrftoken=xyz"}):
            self.assertEqual(parse_cookie_env("OIP_COOKIE_BOB"), {"sessionid": "abc", "csrftoken": "xyz"})
        with mock.patch.dict(os.environ, {"OIP_COOKIE_BOB": "not a cookie"}):
            with self.assertRaises(SystemExit):
                parse_cookie_env("OIP_COOKIE_BOB")

    def test_cli_runs_one_object_from_environment_cookies(self):
        env = {"OIP_COOKIE_BOB": f"who=bob; sessionid={SESSION_SECRET}", "OIP_COOKIE_ALICE": "who=alice",
               "OIP_IDENTITY_BOB": "Signed in as bob", "OIP_IDENTITY_ALICE": "Signed in as alice"}
        with target_server() as base, mock.patch.dict(os.environ, env), tempfile.TemporaryDirectory() as run:
            out = io.StringIO()
            with redirect_stdout(out), mock.patch("oip_http.MIN_INTERVAL_SECONDS", 0):
                main(["--base-url", base, "--path", "/safe/plans/42/", "--canary", canary("safe"),
                      "--identity-path", "/profile/", "--run-dir", run])
            saved = list(Path(run, "interactions").glob("i-*.json"))
        report = json.loads(out.getvalue())
        self.assertEqual(decisions(report)["alice"]["outcome"], "rejected")
        self.assertEqual(decisions(report)["anon"]["outcome"], "rejected")
        self.assertEqual(len(saved), report["summary"]["interactions"])
        self.assertNotIn(SESSION_SECRET, out.getvalue())

    def test_cli_rejects_a_canary_in_the_path(self):
        env = {"OIP_COOKIE_BOB": "who=bob", "OIP_COOKIE_ALICE": "who=alice"}
        with mock.patch.dict(os.environ, env), mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["--path", "/plans/canary-bob-x/", "--canary", "canary-bob-x"])


if __name__ == "__main__":
    unittest.main()
