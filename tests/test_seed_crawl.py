"""Offline tests for src/seed.py and src/crawl.py.

A loopback server stands in for Open Inwoner, using the routes confirmed in
discovery.md. The caller is identified by a `who` cookie. bob owns a private
plan and a shared plan; the plan detail page answers 404 to anyone else and
302 to login for anonymous callers.

Run from the repo root:  python -m pytest tests/ -q
"""

import json
import sys
import tempfile
import unittest
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import crawl as crawl_mod  # noqa: E402
import seed as seed_mod  # noqa: E402
from common import load_config, template  # noqa: E402
from oip_http import SeedObject, session_from_cookies  # noqa: E402

PRIVATE = "3f1c2a9e-0b7d-4c1e-9a55-1d2e3f4a5b6c"
SHARED = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
SECRET = "s3cr3t-session-value-123"
CANARIES: dict[str, str] = {}
REQUESTS: list[tuple[str, str, str]] = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _who(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        return cookie["who"].value if "who" in cookie else "anon"

    def _send(self, code, body="", location=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        REQUESTS.append(("POST", self.path, self._who()))
        self._send(405)

    def do_GET(self):
        who, path = self._who(), self.path.split("?")[0]
        REQUESTS.append(("GET", path, who))
        owners = {PRIVATE: ("bob", CANARIES.get("bob-plan-private", "")),
                  SHARED: ("bob", CANARIES.get("bob-plan-shared", ""))}
        if path == "/":
            self._send(200, '<a href="/collaborate/">Samenwerken</a> <a href="/accounts/logout/">uit</a> '
                            '<a href="http://example.org/x">extern</a> <link href="/static/app.css"> '
                            '<a href="http://localhost:{port}/profile/">profiel</a>'
                       .replace("{port}", str(self.server.server_address[1])))
        elif path == "/collaborate/":
            if who == "anon":
                return self._send(302, location="/accounts/login/?next=/collaborate/")
            links = "".join(f'<a href="/collaborate/{uuid}/">{canary}</a>'
                            for uuid, (owner, canary) in owners.items() if owner == who)
            self._send(200, f"<ul>{links}</ul>")
        elif path.startswith("/collaborate/") and path.count("/") == 3:
            uuid = path.split("/")[2]
            if uuid not in owners:
                return self._send(404)
            if who == "anon":
                return self._send(302, location=f"/accounts/login/?next={path}")
            owner, canary = owners[uuid]
            if who != owner:
                return self._send(404, "<h1>Niet gevonden</h1>")
            self._send(200, f'<h1>{canary}</h1><input name="csrfmiddlewaretoken" value="{SECRET}">'
                            f'<form method="post" action="/collaborate/{uuid}/edit/"></form>')
        elif path == "/profile/":
            self._send(200 if who != "anon" else 302, f"<p>Profiel van {who}</p>",
                       location=None if who != "anon" else "/accounts/login/?next=/profile/")
        else:
            self._send(404)


@contextmanager
def target_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def config_for(base, **crawl):
    config = load_config()
    config["base_url"] = base
    config["crawl"] = {**config["crawl"], "start_paths": ["/"], **crawl}
    return config


def sessions(*actors):
    return {actor: session_from_cookies({"who": actor, "sessionid": SECRET}) for actor in actors}


class SeedCrawlTests(unittest.TestCase):
    def setUp(self):
        REQUESTS.clear()
        CANARIES.clear()

    def test_template(self):
        self.assertEqual(template(f"/collaborate/{PRIVATE}/"), ("/collaborate/<uuid>/", ["uuid"]))
        self.assertEqual(template("/plans/42/edit/"), ("/plans/<int>/edit/", ["int"]))

    def test_init_makes_unique_canaries_for_every_seed_object(self):
        seed = seed_mod.init(load_config())
        canaries = [obj["canary"] for obj in seed["objects"]]
        self.assertEqual(len(set(canaries)), len(canaries))
        self.assertTrue(all(obj["path"] is None and not obj["verified"] for obj in seed["objects"]))
        shared = next(obj for obj in seed["objects"] if obj["ref"] == "bob-plan-shared")
        self.assertEqual(shared["shared_with"], ["carol"])

    def test_crawl_maps_plan_detail_and_stays_inside_the_limits(self):
        with target_server() as base:
            config = config_for(base)
            with crawl_mod.CrawlProbe(sessions("bob", "alice"), base_url=base, min_interval=0) as probe:
                result = crawl_mod.crawl(probe, config, ["bob", "alice"])
        by_template = {e["path_template"]: e for e in result["endpoints"]}
        detail = by_template["/collaborate/<uuid>/"]
        self.assertEqual(detail["in_scope"], "plan_detail")
        self.assertEqual(detail["seen"], {"bob": [200]})
        self.assertIn({"action_template": "/collaborate/<uuid>/edit/", "method": "POST"}, detail["forms"])
        self.assertIn("/profile/", by_template)                       # localhost link kept as same origin
        self.assertIn({"path": "/accounts/logout/", "reason": "blocked_path"}, result["skipped"])
        self.assertTrue(all(method == "GET" for method, _, _ in REQUESTS))
        paths = {path for _, path, _ in REQUESTS}
        self.assertNotIn("/accounts/logout/", paths)
        self.assertNotIn("/static/app.css", paths)
        self.assertNotIn("conversation", result["scope_found"])

    def test_page_budget_is_split_and_enforced(self):
        with target_server() as base:
            config = config_for(base, max_pages=3)
            with crawl_mod.CrawlProbe(sessions("bob", "alice"), base_url=base, min_interval=0) as probe:
                result = crawl_mod.crawl(probe, config, ["bob", "alice"])
        self.assertLessEqual(len(REQUESTS), 3)
        self.assertEqual(result["pages_requested"], len(REQUESTS))
        self.assertTrue(any(who == "alice" for _, _, who in REQUESTS))

    def test_seed_attach_and_verify_from_the_crawl(self):
        seed = seed_mod.init(load_config())
        for obj in seed["objects"]:
            CANARIES[obj["ref"]] = obj["canary"]
        pending = {obj["ref"]: obj["canary"] for obj in seed["objects"]}
        with target_server() as base:
            config = config_for(base)
            with crawl_mod.CrawlProbe(sessions("bob"), base_url=base, min_interval=0,
                                      pending_canaries=pending) as probe:
                result = crawl_mod.crawl(probe, config, ["bob"])
            # The canary shows on the list page and the detail page; attach picks the detail page.
            self.assertEqual(len(result["canary_hits"]["bob-plan-private"]), 2)
            missing = seed_mod.attach(seed, hits=result["canary_hits"])
            self.assertEqual(missing, ["bob-conversation"])
            by_ref = {obj["ref"]: obj for obj in seed["objects"]}
            self.assertEqual(by_ref["bob-plan-private"]["path"], f"/collaborate/{PRIVATE}/")
            self.assertEqual(by_ref["bob-plan-shared"]["path"], f"/collaborate/{SHARED}/")

            objects = [SeedObject.model_validate(o) for o in seed["objects"] if o["path"]]
            with seed_mod.OipHttp(sessions("bob"), base_url=base, objects=objects, min_interval=0) as probe:
                results = seed_mod.verify(probe, seed)
                with tempfile.TemporaryDirectory() as folder:
                    probe.save(folder)
                    saved = "".join(p.read_text() for p in Path(folder, "interactions").glob("*.json"))
        self.assertEqual(results, {"bob-plan-private": "ok", "bob-plan-shared": "ok",
                                   "bob-conversation": "no path"})
        self.assertNotIn(SECRET, saved)
        self.assertNotIn(SECRET, json.dumps(result))

    def test_attach_by_hand_checks_the_template_and_the_deny_list(self):
        seed = seed_mod.init(load_config())
        with self.assertRaises(ValueError):
            seed_mod.attach(seed, ref="bob-plan-private", path="/inbox/conversation/" + PRIVATE + "/")
        with self.assertRaises(ValueError):
            seed_mod.attach(seed, ref="bob-plan-private", path="/admin/plans/" + PRIVATE + "/")
        seed_mod.attach(seed, ref="bob-plan-private", path=f"/collaborate/{PRIVATE}/")
        self.assertEqual(seed["objects"][0]["path"], f"/collaborate/{PRIVATE}/")


if __name__ == "__main__":
    unittest.main()
