"""Stage 0, Seed: the test objects and their canaries, written to seed.json.

Open Inwoner signs residents in through DigiD (a mock locally), so the seed
objects are created by hand in the UI, as the owner. This script does the
rest, in three steps:

  1. init    Make a unique canary per object in config seed_objects and write
             seed.json. Prints what to create in the UI and where to put
             each canary.
  2. attach  Fill in each object's path: either from the crawler's canary_hits
             (endpoints.json, run crawl.py with --seed) or by hand with --path.
             The path must match the object's in-scope template.
  3. verify  The positive control P1: each owner GETs their own object
             through oip_http and must see the canary. Marks every object
             verified or not and saves the interactions.

seed.json is the shape tools/oip_http.py reads:
  {"objects": [{"ref", "owner", "path", "canary", ...}]}

Run from the repo root, with results/ (ignored by Git) as the run folder:
  python src/seed.py init   --run-dir results/<run-id>
  python src/seed.py attach --run-dir results/<run-id> [--ref bob-plan-private --path /collaborate/<uuid>/]
  OIP_COOKIE_BOB='sessionid=...' python src/seed.py verify --run-dir results/<run-id>
"""

from __future__ import annotations

import argparse
import json
import secrets
from pathlib import Path

from common import (DEFAULT_CONFIG, load_config, relative, sessions_from_env, template,
                    write_json)
from oip_http import ADMIN, ANON, OipHttp, SeedObject, positive_control, validate_path


def new_canary(owner: str, kind: str) -> str:
    """e.g. canary-bob-plan-3f9a1c. Random, so it never matches by accident."""
    return f"canary-{owner}-{kind}-{secrets.token_hex(3)}"


def init(config: dict) -> dict:
    scope = {entry["id"]: entry for entry in config.get("scope", [])}
    actors = set(config["actors"])
    objects, refs = [], set()
    for spec in config["seed_objects"]:
        if spec["ref"] in refs:
            raise ValueError(f"seed object {spec['ref']!r} is listed twice")
        if spec["owner"] not in actors or spec["owner"] in (ANON, ADMIN):
            raise ValueError(f"seed object {spec['ref']!r}: owner must be a named actor")
        if spec["endpoint"] not in scope:
            raise ValueError(f"seed object {spec['ref']!r}: endpoint {spec['endpoint']!r} is not in scope")
        refs.add(spec["ref"])
        entry = scope[spec["endpoint"]]
        objects.append({
            "ref": spec["ref"], "owner": spec["owner"], "endpoint": spec["endpoint"],
            "path_template": entry["path_template"], "shared_with": spec.get("shared_with", []),
            "policy": entry.get("policy"), "path": None,
            "canary": new_canary(spec["owner"], entry.get("kind", spec["endpoint"])),
            "put_canary_in": spec.get("put_canary_in"), "verified": False,
        })
    return {"stage": "seed", "objects": objects}


def attach(seed: dict, *, hits: dict[str, list[str]] | None = None,
           ref: str | None = None, path: str | None = None) -> list[str]:
    """Set object paths. Returns the refs still without a path."""
    by_ref = {obj["ref"]: obj for obj in seed["objects"]}
    if ref is not None:
        if ref not in by_ref:
            raise ValueError(f"unknown ref {ref!r}")
        set_path(by_ref[ref], path)
    for name, paths in (hits or {}).items():
        obj = by_ref.get(name)
        if obj is None or obj["path"]:
            continue
        # The canary also shows on list pages; pick the page that matches the template.
        matching = [p for p in paths if template(p)[0] == obj["path_template"]]
        if len(matching) == 1:
            set_path(obj, matching[0])
        elif len(matching) > 1:
            obj["attach_note"] = f"canary on {len(matching)} matching pages; attach by hand"
    return [obj["ref"] for obj in seed["objects"] if not obj["path"]]


def set_path(obj: dict, path: str | None) -> None:
    if not path:
        raise ValueError("give --path")
    if validate_path(path) is not None:
        raise ValueError(f"{path!r} is invalid or on the deny list")
    if template(path)[0] != obj["path_template"]:
        raise ValueError(f"{path!r} does not match {obj['path_template']!r} for {obj['ref']}")
    if obj["canary"] in path:
        raise ValueError("the canary must not appear in the path")
    obj["path"], obj["verified"] = path, False


def verify(probe: OipHttp, seed: dict) -> dict:
    """P1 per object: the owner must get 2xx with the canary."""
    probe.start_stage("seed")
    results = {}
    for obj in seed["objects"]:
        if not obj["path"] or obj["ref"] not in probe.objects:
            obj["verified"] = False
            results[obj["ref"]] = "no path"
            continue
        control = positive_control(probe, obj["ref"], test_id=f"P1:{obj['ref']}")
        ok = (control.outcome == "observed" and control.status is not None
              and 200 <= control.status < 300 and control.canary_found is True)
        obj["verified"] = ok
        obj["p1_interaction_id"] = control.interaction_id
        results[obj["ref"]] = "ok" if ok else (
            f"status {control.status}, canary_found {control.canary_found}"
            if control.outcome == "observed" else control.failure or control.blocked_reason)
    return results


def read_seed(run_dir: Path) -> dict:
    return json.loads((run_dir / "seed.json").read_text(encoding="utf-8"))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Stage 0 (Seed): canaries, paths and the P1 check.")
    parser.add_argument("command", choices=("init", "attach", "verify"))
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--run-dir", type=Path, required=True, help="e.g. results/<run-id>")
    parser.add_argument("--endpoints", type=Path, help="endpoints.json with canary_hits (attach)")
    parser.add_argument("--ref", help="object to attach by hand")
    parser.add_argument("--path", help="its path, e.g. /collaborate/<uuid>/")
    parser.add_argument("--force", action="store_true", help="init: overwrite an existing seed.json")
    args = parser.parse_args(argv)
    config = load_config(args.config)
    seed_file = args.run_dir / "seed.json"

    try:
        if args.command == "init":
            if seed_file.exists() and not args.force:
                parser.error(f"{relative(seed_file)} exists; new canaries would orphan the old ones (use --force)")
            seed = init(config)
            write_json(seed_file, seed)
            print(f"Saved {relative(seed_file)}. Create these objects in the UI, as their owner:")
            for obj in seed["objects"]:
                shared = f", shared with {', '.join(obj['shared_with'])}" if obj["shared_with"] else ""
                print(f"  {obj['ref']}: as {obj['owner']}, a {obj['endpoint']} ({obj['path_template']}){shared}; "
                      f"put {obj['canary']} in {obj['put_canary_in']}")
            print("Then: crawl.py --seed, and seed.py attach --endpoints <run-dir>/endpoints.json")
            return 0

        seed = read_seed(args.run_dir)
        if args.command == "attach":
            endpoints = args.endpoints or (args.run_dir / "endpoints.json")
            hits = (json.loads(endpoints.read_text(encoding="utf-8")).get("canary_hits", {})
                    if endpoints.exists() else {})
            missing = attach(seed, hits=hits, ref=args.ref, path=args.path)
            write_json(seed_file, seed)
            for obj in seed["objects"]:
                print(f"  {obj['ref']}: {obj['path'] or 'no path yet'} {obj.get('attach_note', '')}".rstrip())
            return 1 if missing else 0

        owners = sorted({obj["owner"] for obj in seed["objects"] if obj["path"]})
        objects = [SeedObject.model_validate(obj) for obj in seed["objects"] if obj["path"]]
        with OipHttp(sessions_from_env(owners), base_url=config["base_url"], objects=objects) as probe:
            results = verify(probe, seed)
            probe.save(args.run_dir)
        write_json(seed_file, seed)
        for ref, result in results.items():
            print(f"  P1 {ref}: {result}")
        return 0 if all(result == "ok" for result in results.values()) else 1
    except ValueError as error:
        parser.exit(2, f"seed {args.command} failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
