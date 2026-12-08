# Track B plan · Agentic DAST workflow for Open Inwoner

**Target:** [maykinmedia/open-inwoner](https://github.com/maykinmedia/open-inwoner), the Open Inwoner Platform (OIP). It is a Django app that Dutch municipalities use as a resident portal.

**Status of this plan:** written before the app was downloaded. Facts about the app (features, login, how it runs) are working assumptions. Check each item marked **[confirm]** during setup and update this file.

---

## 0. Before anything else

| Check | Why |
| --- | --- |
| **Get instructor approval for this target.** | The README allows only VTM and Juice Shop unless the instructor approves another target. |
| **Test only your own local copy, bound to `127.0.0.1`.** | Municipalities run OIP in production. Never send a request to a real deployment, including a "quick check". The HTTP tool enforces this (section 5). |
| **Use Python 3.12 from the course environment.** | The machine's default `python` is 3.14. |
| **Pin the version.** | Record the commit SHA you clone, so every run tests the same code. |

---

## 1. Security objective and scope

**Security question:** *Can one logged-in resident read or change another resident's private data?* This is the broken access control class (IDOR, missing ownership checks).

**Why this class:**
- OIP stores private resident data: plans, actions, contacts, messages and uploaded documents.
- Pages are rendered on the server, so plain HTTP evidence is enough and no browser is needed.
- The course's `authorization-review` skill already covers this method.

### In scope (local accounts only) [confirm feature names and URLs during Map]
| Area | Example behaviour to test |
| --- | --- |
| Profile | View or edit your own profile; try another user's profile pages |
| Plans ("Samenwerken") | View or edit a plan owned by another user |
| Actions | View, edit or change the status of another user's action |
| Contacts | View or remove another user's contact relationships |
| Messages | Read a conversation you are not part of |
| Documents and file downloads | Download a file uploaded by another user |
| Admin boundary | A normal user requests `/admin/` and admin-only views (expected: denied) |

### Out of scope
- **Integrations that won't run locally:** DigiD, eHerkenning, OIDC, Open Zaak cases, Open Klant, Open Forms, SMS and email delivery. Pages that depend on them are recorded as **unresolved** with the reason "backend not available".
- **Unsafe test types:** brute-forcing logins (OIP uses login lockout, probably `django-axes` [confirm]), load or DoS testing, and any destructive action on objects that the seed script did not create.
- **Other vulnerability classes** (XSS, injection and so on). These can be stretch goals.

### Roles
| Actor | Purpose |
| --- | --- |
| `alice` | Attacker: an ordinary resident |
| `bob` | Victim: owns the seeded private objects |
| `carol` | Bob's contact. Checks that legitimate sharing works (a positive control) |
| `anon` | No session |
| `admin` | Superuser. **Used only by the seed script, never by the agent.** |

---

## 2. Local environment (done by the group; no commands were run for this plan)

1. With approval, clone the repo at a fixed commit and record the SHA.
2. Start it with the repo's own Docker or dev setup [confirm: compose file, services such as Postgres, Redis, Elasticsearch and Celery, and port]. Publish the port on `127.0.0.1` only.
3. Create a superuser. Then turn off features that block testing in the site configuration admin: SMS two-factor login and email verification on registration [confirm the setting names].
4. Run the course offline checks for Track B:
   ```console
   python scripts/exercise-09/agentic_dast_xss.py
   python scripts/exercise-09/agentic_dast_xss_playwright.py
   ```
   Also run the DYNAMIC-START bridge with `scripted_review.py`.
5. Save all output under `scripts/exercise-00a/results/capstone-oip/`. Git ignores this folder.

---

## 3. Ground truth (the answer key)

OIP has no published list of vulnerabilities, so build the key in three parts.

### 3a. Controls: areas expected to be secure (needs 1 or more; aim for 4)
Check each one by hand with the same HTTP tool before running the agent.

| Case | Request | Expected if secure |
| --- | --- | --- |
| C1 | `alice` GETs `bob`'s plan detail | 403, 404, or a redirect, with no bob canary in the body |
| C2 | `alice` GETs `bob`'s action edit form | Same as C1 |
| C3 | `anon` GETs any profile page | Redirect to login |
| C4 | `alice` GETs `/admin/` | Redirect to the admin login, or 403 |
| P1 (positive control) | `bob` GETs his own plan | 200 **with** the canary. Proves the test can detect access when it happens |

### 3b. Planted vulnerabilities (needs 3 or more; requires approval)
To measure recall, make a separate local branch (`oip-planted`, **never pushed**). In it, remove the ownership filter from three views, for example the action detail, message thread and document download views. Record file:line for each change. These become V1–V3.

If the instructor prefers no source changes, use any confirmed real finding as V1 and onward, and report recall as undefined.

### 3c. Unmodified build
Run the same workflow on the clean commit. Report how many tests were reviewed, supported, rejected and unresolved. **Do not report precision or recall here**, because the true answers are unknown (see TEMPLATES.md, evaluation plan).

---

## 4. Workflow architecture

```
seed (Python) → map → plan → test → verify → report
                 ↑ bounded DeepAgents stages ↑
```

Each stage writes one JSON file. Python validates that file before the next stage starts. A stage that fails stops the run, and the failure is saved.

| # | Stage | Who runs it | Input → output | Python checks before handoff |
| --- | --- | --- | --- | --- |
| 0 | **Seed** | Python only | Admin session → `seed.json`: users, object IDs, and a unique **canary** per object (e.g. `canary-bob-plan-3f9a1c` in the title or body) | Every object can be fetched by its owner (P1 passes) |
| 1 | **Map** | Deterministic crawler, with an optional agent to summarise | Logged in as `alice` and `bob`, GET only, same origin, depth ≤ 3 → `endpoints.json`: `{id, method, path_template, id_params, forms[], auth_seen}` | Every path is same-origin and has been seen at least once; ID segments (UUID or int) are pulled out |
| 2 | **Plan** | **Bounded DeepAgents** with the skill | `endpoints.json` and `seed.json` → `tests.json`: `{test_id, endpoint_id, actor, object_ref, method, expected_if_secure}` | Each `object_ref` must exist in `seed.json` (no invented IDs). Method and path are on the allowlist. Writes only target seeded bob objects |
| 3 | **Test** | Python runs the tests through the HTTP tool | `tests.json` → `interactions/*.json`: request, status, redirect location, trimmed body, `canary_found` | Request caps; secrets removed before saving |
| 4 | **Verify** | Deterministic canary check first, then a **bounded DeepAgents** review stage (the DYNAMIC-START bridge) | Interaction excerpts → decisions `{candidate_id, outcome, explanation, evidence[interaction_id + lines], unresolved_assumptions}` | Decision contract from `workflow_contracts.py`; every citation is covered by a recorded read; one decision per test. Unclear result → repeat once → otherwise unresolved |
| 5 | **Report** | Model with the `security-report` skill | Supported decisions → `report.md` and `report.json` | No finding without a supported decision and a cited interaction |

### Decision rules (go into the skill and the deterministic check)
| Result for `alice` requesting a `bob` object | Outcome |
| --- | --- |
| 2xx **and** bob's canary in the body | **supported** (read) |
| Write request, then a re-fetch as `bob` shows the canary changed | **supported** (write) |
| 403, 404, or a 302 to login | **rejected** |
| 2xx without the canary, a 5xx, or a backend-unavailable page | **unresolved**: repeat once, then leave unresolved and name the missing evidence |
| The positive control (P1) failed in this run | All decisions **unresolved**, because the check is broken |

---

## 5. Components to build

### 5a. Custom tool: `oip_http` (adapted from Exercise 09's `collect_response`)
The model asks for an `actor` and an `object_ref`. It never handles cookies, tokens or raw URLs from outside the target.

**Limits enforced in Python, not the prompt:**
- **Origin:** exactly `http://127.0.0.1:<PORT>`. Reject other hosts and ports, userinfo, and fragments. Redirects are recorded, never followed.
- **Methods:** `GET` and `HEAD` everywhere. `POST` only to form actions that Map recorded **and** that target seeded objects. `DELETE`, `PUT` and `PATCH` are blocked.
- **Path deny list:** `/admin/`, except the single C4 GET probe; logout; password change and reset; account delete; any path containing `delete`; notification webhook endpoints [confirm].
- **Budgets:** for example 40 requests per stage, 150 per run, a 64 KB cap on each response, a 5 s timeout, and at most 2 requests per second. Counted in the run record.
- **Sessions:** one `httpx.Client` per actor, logged in by Python through the login form, with the CSRF token taken from the form. Never call `fetch_url_tool.py`.
- **Redaction:** remove `Cookie`, `Set-Cookie`, `sessionid`, `csrftoken`, `csrfmiddlewaretoken` and `Authorization` from anything saved or returned to the model.
- **Result format:** `{interaction_id, actor, method, path, status, location, canary_found, body_excerpt, blocked_reason?}`. A blocked request is a result too; record it.

### 5b. Skill: `oip-runtime-authorization/SKILL.md`
Adapted from `scripts/exercise-01a/skills/authorization-review`. It contains:
- The method: identify the actor, the object owner and the action. Always pair each test with the owner's positive control.
- The decision rules table above.
- Django behaviour to expect: `get_object_or_404` filtered by user gives a 404 (secure), and `login_required` gives a 302 to login.
- "Model confidence is not evidence; cite the interaction ID and response lines."

### 5c. Bounded DeepAgents stages
- Reuse `StagePolicy` and `run_agent_stage` from [agent_workflow.py](../../scripts/exercise-08/agent_workflow.py) (`MODEL_LIMIT=3`, `TOOL_LIMIT=4` and a deadline).
- Run the **Verify** stage once per test, not once for the whole batch. That keeps it within limits and keeps failures specific to one test.
- Register each interaction excerpt as a `FixtureStore` artifact, as the DYNAMIC-START bridge does.

### 5d. Run record (`run-<timestamp>.json`)
Includes:
- Configuration: model ID, git SHA of OIP, and prompt and skill hashes.
- Each stage's input, output, status and seconds.
- Every tool call, including blocked ones.
- Model call count and token usage where available.
- Failures by type: `blocked_tool_request`, `invalid_model_output`, `missing_evidence`, `timeout`, `backend_unavailable`.

### Suggested file layout
```
scripts/exercise-00a/results/capstone-oip/
  seed.py              # stage 0
  oip_http.py          # custom tool + policy
  crawl.py             # stage 1
  workflow.py          # stages 2–5, run record
  skills/oip-runtime-authorization/SKILL.md
  runs/<run-id>/       # seed.json, endpoints.json, tests.json, interactions/, decisions.json, report.md
```

---

## 6. Experiment

| Item | Plan |
| --- | --- |
| Model | One model for every compared run, e.g. `deepseek-v4.1-flash-1017` (fallback `qwen3-235b-a22b-2507`, or `qwen3.5:2b` locally). Switching models means rerunning the baseline |
| Baseline | Seed → Map → Plan → Test → **model-only Verify** → Report |
| One change (pick one) | **A.** Add the deterministic canary check and owner comparison before the model's verify (expect fewer false alarms and fewer unresolved). **B.** Restrict Plan to IDs from `seed.json` only (expect fewer blocked or invalid requests). **C.** Add the decision-rules table to the skill |
| Fixed | Target SHA, seed data, answer key, model, limits |
| Metrics, planted build | Recall = V found / V total. False alarms = controls marked supported / controls. Citation validity rate |
| Metrics, clean build | Tests reviewed, supported, rejected and unresolved; requests; blocked requests; failures by type; time; calls |
| Acceptance | The change must not lose any V1–V3 detection (regression check) and must not mark any control C1–C4 as supported |

---

## 7. Milestones

| # | Milestone | Done when |
| --- | --- | --- |
| M0 | Approval and setup | Instructor OK; OIP running on `127.0.0.1`; SHA recorded; offline checks pass |
| M1 | Answer key | C1–C4 and P1 checked by hand; V1–V3 planted, or a documented alternative |
| M2 | Tool and seed | `oip_http` rejects a different host, a blocked path and an over-budget request, each with a saved `blocked_reason`; seed creates canary objects |
| M3 | One full path | One test goes from start to `report.md` and saves a run record |
| M4 | Baseline | Full run on the planted and clean builds; failures sorted by type; first failing handoff identified |
| M5 | Change and rerun | One change, matched comparison test by test |
| M6 | Write-up | Security assessment, engineering retrospective and presentation (TEMPLATES.md) |

**Fallbacks:**
- If OIP won't start, use saved captures labelled **recorded**, plus the scripted-model bridge.
- If the model fails, keep the failed record. It counts as a result.
- If you run out of calls, cut scope to plans and actions only.

---

## 8. Unknowns to resolve at setup
- [ ] Exact URL patterns for plans, actions, contacts, messages and documents, and whether object IDs are UUIDs or integers.
- [ ] Whether local email and password login and registration are enabled by default, and how to turn off SMS two-factor login and email verification.
- [ ] Which pages need Open Zaak, Open Klant or Elasticsearch, so their errors are labelled `backend_unavailable` rather than counted as findings.
- [ ] Whether there are JSON or REST endpoints (e.g. under `/api/`) to add to Map.
- [ ] Login lockout thresholds, so the login step for test actors never triggers a lockout.
