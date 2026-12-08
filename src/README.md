# Seed and map (stages 0 and 1)

Glue between the endpoints confirmed in [discovery.md](../discovery.md) and the HTTP tool in [tools/oip_http.py](../tools/oip_http.py). Every request goes through the tool, so its host lock, deny list, budgets, rate limit and redaction apply, and every request is saved as an interaction.

| File | Stage | Does |
| --- | --- | --- |
| `seed.py` | 0 Seed | Makes a canary per seed object, fills in each object's path, and runs the owner's positive control (P1). Writes `seed.json`. |
| `crawl.py` | 1 Map | GET-only, same-origin crawl per actor, depth and page limits from config. Writes `endpoints.json`, grouped by path template, with the scope each template matches. |
| `common.py` | | Config loading, sessions from environment cookies, path templates. |
| [`../config/target_config.json`](../config/target_config.json) | | Base URL, actors, crawl limits, the in-scope endpoints and the seed objects. |

Open Inwoner signs residents in through DigiD, so the seed objects are created by hand in the UI. The scripts do the rest.

## One run

Use the course Python 3.12 environment, from the repo root. Run output goes in `results/`, which Git ignores.

```sh
RUN=results/run-001

# 1. Canaries. Prints which object to create as whom, and where to put the canary.
python src/seed.py init --run-dir $RUN

# 2. Create the objects in the UI. Then copy each actor's Cookie header into the environment.
export OIP_COOKIE_BOB='sessionid=...'
export OIP_COOKIE_ALICE='sessionid=...'

# 3. Map. With --seed it also reports which pages show each canary.
python src/crawl.py --run-dir $RUN --seed $RUN/seed.json

# 4. Fill in the object paths from the crawl (or by hand with --ref and --path).
python src/seed.py attach --run-dir $RUN

# 5. P1: each owner must see their own canary.
python src/seed.py verify --run-dir $RUN
```

`$RUN` then holds `seed.json`, `endpoints.json` and `interactions/`, the input for the workflow (stages 2–5, see [docs/workflow-build-prompt.md](../docs/workflow-build-prompt.md)).

## Tests

```sh
python -m pytest tests/ -q
```

## Open points

- **Port.** The config uses `127.0.0.1:9000`, the nginx port from `discovery.md`. The tool only accepts `127.0.0.1`, not `localhost`.
- **The conversation object** depends on the local messaging setup. If it can't be created, remove it from `seed_objects`.
- **Participants.** The shared plan needs `carol` added as a participant through the UI, so it serves as the sharing control.
- **`crawl.py` hooks into the tool's private `_inspect` method** to read links from the body the tool already fetched. If the tool changes that method, the crawler needs the same change; a public hook in the tool would be cleaner.
