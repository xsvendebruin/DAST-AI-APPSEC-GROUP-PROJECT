"""Shared helpers for seed (stage 0) and map (stage 1).

Loads config/target_config.json, builds actor sessions from environment
cookies, and turns concrete paths into templates such as /collaborate/<uuid>/.
All HTTP goes through tools/oip_http.py, so its limits apply.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from oip_http import ANON, parse_cookie_env, session_from_cookies, _env_name  # noqa: E402

DEFAULT_CONFIG = ROOT / "config" / "target_config.json"
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
INT = re.compile(r"^[0-9]+$")


def load_config(path: str | Path = DEFAULT_CONFIG) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def sessions_from_env(actors) -> dict:
    """One client per named actor, from OIP_COOKIE_<ACTOR>. anon needs none."""
    return {actor: session_from_cookies(parse_cookie_env(_env_name("OIP_COOKIE", actor)))
            for actor in actors if actor != ANON}


def template(path: str) -> tuple[str, list[str]]:
    """'/collaborate/3f..e1/' -> ('/collaborate/<uuid>/', ['uuid'])."""
    parts, params = [], []
    for segment in path.split("/"):
        if UUID.match(segment):
            parts.append("<uuid>")
            params.append("uuid")
        elif INT.match(segment):
            parts.append("<int>")
            params.append("int")
        else:
            parts.append(segment)
    return "/".join(parts), params


def scope_for(path_template: str, config: dict) -> str | None:
    """The scope id whose path_template matches, if any."""
    for entry in config.get("scope", []):
        if entry["path_template"] == path_template:
            return entry["id"]
    return None


def write_json(path: str | Path, data: dict) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def relative(path: str | Path) -> str:
    """Store paths relative to the repo root, never absolute."""
    path = Path(path).resolve()
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return path.name
