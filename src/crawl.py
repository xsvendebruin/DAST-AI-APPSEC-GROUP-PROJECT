"""Stage 1, Map: a deterministic, GET-only, same-origin crawler.

Every request goes through tools/oip_http.py (host lock, deny list, budgets,
rate limit, redaction, interaction records). The crawler only adds link and
form extraction on top, by reading the body the tool already fetched.

Output: endpoints.json, grouped by path template, e.g.

  {"id": "e03", "method": "GET", "path_template": "/collaborate/<uuid>/",
   "id_params": ["uuid"], "in_scope": "plan_detail",
   "seen": {"bob": [200], "alice": [404]}, "forms": [...], "example_paths": [...]}

If seed.json holds canaries that are not yet linked to a path, the crawler
reports where each one appeared (canary_hits), so `seed.py attach` can fill in
the object's path. The crawler never sends POST, never follows a form, and
never requests a path on the deny list.

Run from the repo root:
  OIP_COOKIE_BOB='sessionid=...' OIP_COOKIE_ALICE='sessionid=...' \\
    python src/crawl.py --run-dir results/<run-id> [--seed results/<run-id>/seed.json]
"""

from __future__ import annotations

import argparse
import hashlib
import html
from collections import deque
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from common import (DEFAULT_CONFIG, load_config, relative, scope_for, sessions_from_env,
                    template, write_json)
from oip_http import ANON, OipHttp, redact, validate_path

SAME_HOSTS = ("127.0.0.1", "localhost")   # the app may print localhost in absolute links
MAX_FORMS_PER_TEMPLATE = 10
MAX_EXAMPLES = 3


class LinkParser(HTMLParser):
    """Collect <a href>, <link href> and <form action method> from one page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[tuple[str, str]] = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("a", "link") and attrs.get("href"):
            self.links.append(attrs["href"])
        elif tag == "form":
            self.forms.append((attrs.get("action") or "", (attrs.get("method") or "GET").upper()))


class CrawlProbe(OipHttp):
    """OipHttp that also keeps the links, forms and pending canaries of the last page.

    Hooks into OipHttp._inspect, which sees the body the tool already read
    (capped at 64 KB). Nothing extra is sent.
    """

    def __init__(self, *args, pending_canaries: dict[str, str] | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.pending = dict(pending_canaries or {})
        self.last_page: dict | None = None

    def _inspect(self, raw, path, canary_ref, identity_marker, secrets):
        fields = super()._inspect(raw, path, canary_ref, identity_marker, secrets)
        text = raw.decode("utf-8", errors="replace")
        parser = LinkParser()
        try:
            parser.feed(text)
        except Exception:                     # malformed HTML: keep what was parsed
            pass
        unescaped = html.unescape(text)
        hits = [ref for ref, canary in self.pending.items()
                if canary not in path and (canary in text or canary in unescaped)]
        self.last_page = {"links": parser.links, "forms": parser.forms, "canary_hits": hits}
        return fields


def to_local_path(href: str, current: str, base_url: str) -> str | None:
    """A same-origin path without query or fragment, or None if it leaves the target."""
    href = href.strip()
    if not href or href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
        return None
    absolute = urljoin(base_url + current, href)
    parts, base = urlsplit(absolute), urlsplit(base_url)
    if parts.scheme != "http" or parts.hostname not in SAME_HOSTS or parts.port != base.port:
        return None
    if parts.username or parts.password:
        return None
    return parts.path or "/"


def skipped_asset(path: str, crawl: dict) -> bool:
    lower = path.lower()
    return (any(lower.startswith(prefix) for prefix in crawl.get("skip_prefixes", []))
            or any(lower.endswith(ext) for ext in crawl.get("skip_extensions", [])))


def crawl(probe: CrawlProbe, config: dict, actors: list[str]) -> dict:
    """Breadth-first per actor, GET only, depth and page limits from config."""
    settings = config["crawl"]
    max_depth, max_pages = settings["max_depth"], settings["max_pages"]
    probe.start_stage("map", budget=max_pages)
    secrets = probe._secrets()
    endpoints: dict[str, dict] = {}
    skipped: dict[str, str] = {}
    canary_hits: dict[str, list[str]] = {}
    pages = 0

    share = max(1, max_pages // max(1, len(actors)))    # each actor gets an equal share
    for number, actor in enumerate(actors, 1):
        limit = max_pages if number == len(actors) else min(max_pages, pages + share)
        queue = deque((path, 0) for path in settings["start_paths"])
        seen: set[str] = set()
        while queue and pages < limit:
            path, depth = queue.popleft()
            if path in seen:
                continue
            seen.add(path)
            if (reason := validate_path(path)) is not None:
                skipped[redact(path, secrets)] = reason
                continue
            if skipped_asset(path, settings):
                continue
            probe.last_page = None
            item = probe.request({"actor": actor, "method": "GET", "path": path}, issued_by="harness",
                                 test_id=f"map:{actor}")
            if item.outcome == "blocked":
                skipped[redact(path, secrets)] = item.blocked_reason or "blocked"
                if item.blocked_reason in ("stage_budget_exhausted", "run_budget_exhausted"):
                    break
                continue
            pages += 1
            path_template, params = template(path)
            entry = endpoints.setdefault(path_template, {
                "method": "GET", "path_template": path_template, "id_params": params,
                "in_scope": scope_for(path_template, config), "seen": {}, "forms": [],
                "example_paths": [], "interaction_ids": [],
            })
            entry["seen"].setdefault(actor, [])
            status = item.status if item.outcome == "observed" else item.failure
            if status not in entry["seen"][actor]:
                entry["seen"][actor].append(status)
            entry["interaction_ids"].append(item.interaction_id)
            safe_path = redact(path, secrets)
            if safe_path not in entry["example_paths"] and len(entry["example_paths"]) < MAX_EXAMPLES:
                entry["example_paths"].append(safe_path)
            if item.location:
                target = to_local_path(item.location, path, probe.base_url)
                if target:
                    entry.setdefault("redirects_to", [])
                    if template(target)[0] not in entry["redirects_to"]:
                        entry["redirects_to"].append(template(target)[0])
            page = probe.last_page
            if not page:
                continue
            for ref in page["canary_hits"]:
                hits = canary_hits.setdefault(ref, [])
                if safe_path not in hits:
                    hits.append(safe_path)
            for action, method in page["forms"]:
                target = to_local_path(action, path, probe.base_url) if action else path
                if target is None:
                    continue
                form = {"action_template": template(target)[0], "method": method}
                if form not in entry["forms"] and len(entry["forms"]) < MAX_FORMS_PER_TEMPLATE:
                    entry["forms"].append(form)
            if depth < max_depth:
                for href in page["links"]:
                    target = to_local_path(href, path, probe.base_url)
                    if target and target not in seen:
                        queue.append((target, depth + 1))

    ordered = sorted(endpoints.values(), key=lambda e: (e["in_scope"] is None, e["path_template"]))
    for number, entry in enumerate(ordered, 1):
        entry["id"] = f"e{number:02d}"
    return {
        "endpoints": [{"id": e.pop("id"), **e} for e in ordered],
        "skipped": [{"path": path, "reason": reason} for path, reason in sorted(skipped.items())],
        "canary_hits": canary_hits,
        "pages_requested": pages,
        "scope_found": sorted({e["in_scope"] for e in ordered if e["in_scope"]}),
        "scope_missing": sorted({s["id"] for s in config.get("scope", [])}
                                - {e["in_scope"] for e in ordered if e["in_scope"]}),
    }


def pending_from_seed(seed_path: Path | None) -> dict[str, str]:
    if not seed_path or not seed_path.exists():
        return {}
    import json
    data = json.loads(seed_path.read_text(encoding="utf-8"))
    return {obj["ref"]: obj["canary"] for obj in data.get("objects", []) if obj.get("canary")}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Stage 1 (Map): GET-only crawl through oip_http.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--run-dir", type=Path, required=True, help="e.g. results/<run-id>")
    parser.add_argument("--seed", type=Path, help="seed.json, to report where its canaries appear")
    parser.add_argument("--actor", action="append", dest="actors", help="Override config crawl.actors")
    args = parser.parse_args(argv)

    config = load_config(args.config)
    actors = args.actors or config["crawl"]["actors"]
    sessions = sessions_from_env(actors)
    with CrawlProbe(sessions, base_url=config["base_url"],
                    pending_canaries=pending_from_seed(args.seed)) as probe:
        result = crawl(probe, config, actors)
        probe.save(args.run_dir)
        summary = probe.summary()
    output = {
        "stage": "map",
        "config": relative(args.config),
        "config_sha256": hashlib.sha256(args.config.read_bytes()).hexdigest(),
        "actors": [a for a in actors if a != ANON] + ([ANON] if ANON in actors else []),
        **result,
        "tool_summary": summary,
    }
    path = write_json(args.run_dir / "endpoints.json", output)
    print(f"Saved {relative(path)}: {len(output['endpoints'])} endpoint templates, "
          f"{output['pages_requested']} pages, in scope found {output['scope_found']}, "
          f"missing {output['scope_missing']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
