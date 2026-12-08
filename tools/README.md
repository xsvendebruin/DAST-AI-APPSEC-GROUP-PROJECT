# `oip_http`: the HTTP tool for the Open Inwoner BOLA workflow (Track B)

`oip_http.py` implements section 5a of
[OPEN-INWONER-DAST-PLAN.md](../OPEN-INWONER-DAST-PLAN.md). The tool sends
bounded, read-only requests to a local Open Inwoner instance and records each
one as an interaction. The skill and the stage prompts cite evidence by those
interaction IDs. The deterministic canary check (stage 4) follows the plan's
decision rules.

The safety boundary is in Python, not in the prompt, following two course
patterns. From the Exercise 09 collector: a byte cap, a deadline, redirects
that are recorded but not followed, and a loopback-only target. From the
Exercise 04a reader: strict pydantic input and output, and a closed set of
blocked reasons.

## Values for the Todo placeholders

| Placeholder | Value |
| --- | --- |
| `{{HTTP_TOOL}}` | `oip_http`, with arguments `actor`, `method` (`GET` or `HEAD`), and exactly one of `object_ref` or `path`. The tool has no body argument, because it is read-only for now. |
| `{{SESSION_LABELS}}` | `alice` (attacker), `bob` (owner of the seeded objects), `carol` (bob's contact), `anon` (no session). `admin` is refused as an actor. |
| `{{INTERACTION_ID}}` | `interaction_id`, formatted `i-0001`, `i-0002`, and so on. Every call gets one, including blocked calls and Python's own checks. |

## What the model can and cannot do

The model chooses an **actor** and either an **`object_ref`** from
`seed.json` or a site-relative **`path`** for a page that is not a seeded
object. With an `object_ref`, the tool resolves the path itself and reports
`canary_found`. The model never supplies a marker.

The model cannot log in, send a write, choose a host or port, follow a
redirect, or see a cookie or CSRF token. These limits are set in code:

| Limit | Value |
| --- | --- |
| Origin | exactly `http://127.0.0.1:<port>`. Other hosts, ports, `https`, userinfo and fragments are refused |
| Methods | `GET` and `HEAD`. `POST` to Map-recorded forms on seeded objects is a planned follow-up |
| Deny list | `/admin` (also `/nl/admin/` and percent-encoded forms), and any path containing `logout`, `password`, `delete` or `webhook`. The single C4 probe goes through `admin_probe()` |
| Budgets | 40 requests per stage and 150 per run, at most 2 requests per second |
| Response | 64 KB cap, 5 s timeout, requested uncompressed. A compressed body is a failure, not a silent miss |
| Redaction | CSRF hidden inputs, `csrftoken`, `sessionid` and `Authorization` values, and every cookie value the sessions hold, are removed from excerpts and locations before they are stored or returned |

## Interaction record

Each call returns an `Interaction`, and `probe.save(run_dir)` writes each one
to `interactions/<interaction_id>.json`. The first nine fields are the plan's
result format:

`interaction_id, actor, method, path, status, location, canary_found, body_excerpt, blocked_reason`

The record adds these fields:

- `outcome`: `observed`, `blocked` or `failed`.
- `failure`: `timeout`, `connect_failed`, `http_error` or `encoded_response`.
- `canaries_seen`: every seeded object whose canary appears in the response, which catches list pages that leak an object. A canary that appears in the request URL is ignored, because the page may just be echoing the URL.
- `excerpt_first_line`: the excerpt keeps whole lines around the canary, so the verify stage can cite line numbers.
- `body_sha256`, `truncated`, `stage`, `test_id`, `issued_by` (`model` or `harness`), and `seconds`.

`probe.summary()` gives the counts for the run record (plan 5d): requests per
stage, `blocked_tool_request`, blocked requests by reason, and failures by type.

## `seed.json` shape the tool reads

```json
{"objects": [
  {"ref": "bob-plan-1", "owner": "bob", "path": "/plans/<uuid>/", "canary": "canary-bob-plan-3f9a1c"}
]}
```

The owner must be one of the actors. The path must pass the deny list. The
canary must not appear in its own path, and should be unique per object.
Other keys are ignored, so the seed script can store more.

## Canary check (plan section 4)

`canary_check(control, compared)` decides one test. `run_test()` runs one
`tests.json` entry and applies the check. If the result is unclear, it repeats
the request once.

| Compared actor gets | Outcome | `rule` |
| --- | --- | --- |
| 2xx with the object's canary | supported | `supported` |
| 401, 403 or 404 without the canary | rejected | `denied_status` |
| A redirect to `/accounts/login` or `/admin/login` [confirm] | rejected | `redirect_to_login` |
| A refusal, but the actor fails its identity check | unresolved | `session_not_confirmed` |
| 2xx without the canary, a 5xx, or an unknown redirect, still unclear after one repeat | unresolved | `no_canary`, `server_error`, `unknown_redirect` |
| The request was blocked | unresolved | `request_blocked` |
| The owner's P1 is not 2xx with the canary | unresolved | `positive_control_failed` |

## Use it against Open Inwoner

1. Start the target and confirm the port. Python logs in the actors and loads
   the seed. The model never does this:

   ```python
   from oip_http import OipHttp, form_login, load_seed, create_tool, positive_control, run_test

   base = "http://127.0.0.1:8000"
   login = "/accounts/login/"                     # [confirm] the real login path and field names
   sessions = {name: form_login(base, login, {"username": name, "password": "<from .env>"})
               for name in ("alice", "bob", "carol")}
   identity = {name: ("/profile/", "<that user's display name>") for name in sessions}
   probe = OipHttp(sessions, base_url=base, objects=load_seed("results/.../seed.json"),
                   identity_checks=identity)
   ```

   Keep passwords and cookies in `.env` or in environment variables. Never put
   them in prompts, reports or Git.

2. In an agent stage, call `probe.start_stage("map")` and bind
   `create_tool(probe)`. If the model sends invalid arguments, the call is
   recorded as a blocked interaction and returned to the model, rather than
   raising an exception in the agent loop.

3. In the test stage, Python runs the plan:

   ```python
   probe.start_stage("test")
   control = positive_control(probe, "bob-plan-1")             # P1
   result = run_test(probe, {"test_id": "T1", "actor": "alice", "object_ref": "bob-plan-1",
                             "method": "GET"}, control)
   probe.admin_probe("alice")                                   # C4, once per run
   probe.save("results/<run-id>")
   ```

## Check one object from the command line

Cookies come from `OIP_COOKIE_<ACTOR>`, and identity values from
`OIP_IDENTITY_<ACTOR>`. Keeping them in the environment keeps them out of
shell history and out of the printed report:

```bash
export OIP_COOKIE_BOB='sessionid=...'
export OIP_COOKIE_ALICE='sessionid=...'
```

```bash
python tools/oip_http.py --path /plans/<uuid>/ --canary canary-bob-plan-3f9a1c --run-dir results/manual
```

The command runs P1 as `bob`, then the same request as `alice` and as `anon`.
Add `--identity-path /profile/` to check each session, with
`OIP_IDENTITY_<ACTOR>` set.

## Run the tests

Use the course venv (Python 3.12). The tests start a loopback server and need
no target:

```bash
python -m pytest tests/ -q
```

## Not done yet

- **`POST` support.** It should accept only form actions that Map recorded on
  seeded `bob` objects, and the tool should add the CSRF token itself.
- **The [confirm] items.** These are OIP's login path, the login-redirect
  prefixes, webhook paths and the port. The `capstone-access-review` branch
  uses port 9000; pass that as `base_url` if the team settles on it.
