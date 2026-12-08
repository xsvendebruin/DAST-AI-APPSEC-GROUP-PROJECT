# Track B · DAST on Open Inwoner

**In plain English:** We checked the running app first. A signed-in test user could open a plan they created, a listed conversation, and their own profile. Without signing in, the profile sent us to the login page. Separately, we checked whether two AI models could tell the difference between “the server returned HTTP 200” and “the creator actually saw the plan.” GPT could once we added who opened it and what page appeared. GLM’s reply did not match the required format.

## 1 · Define and evaluate

- **Security question:** Can only participants view a collaboration plan?
- **Scope:** Open Inwoner v2.5.1 at `localhost:9000`, synthetic accounts, and read-only navigation. Discovery confirmed plan detail, conversation detail, and profile; we chose `GET /collaborate/<uuid>/` for evaluation.
- **Risk:** Plan details can contain personal goals, notes, and files. The team confirmed the intended policy: participants may view the plan; nonparticipants should see no plan content.
- **Evaluation:** Three labeled synthetic cases: allowed, denied, and unknown relationship. With enough evidence, the model should support the expected outcome; with missing evidence, it should return `unresolved`. The labels are withheld from the model.

---

## 2 · Design and implement

**Local browser → reviewed capture metadata → bounded DeepAgents review → checked JSON report**

- The browser interacts with the running application. A human checks the identity, route, and visible result before recording an effect.
- The **Broken Access Control** skill guides one review stage. Its read-only tool can access only the registered evidence artifact, not the application, cookies, or raw page content.
- The harness checks citations against the lines actually read, scores against the case key, and records failures separately. The [terminal commands](README.md#compare-the-two-models-on-the-same-synthetic-cases) document the replay.

---

## 3 · Execute and investigate

**Live checks on port 9000:** All three discovery routes were checked again on December 8, 2026, through normal browser navigation or a terminal request. No AI model was involved in these live checks.

| Live check | Result |
| --- | --- |
| Plan detail, signed in | **200**; the creator saw the plan goal |
| Conversation, signed in | **200**; synthetic messages were visible |
| Profile, signed in | **200**; the test user saw their own profile |
| Profile, anonymous | **302** to login; only the login page returned **200** |
| Public control `/products/`, anonymous | **200** |

**Separate model replay:** The hosted models reviewed only the earlier normalized plan observation, not the site. The conversation and profile checks were not model runs.

| Same browser capture | Baseline: HTTP status only | Variant: status + reviewed effect |
| --- | --- | --- |
| `gpt-oss-120b` | `unresolved` (expected) | `unresolved` (expected `supported`) |
| `glm-5.3-flash` | `unresolved` (expected) | `invalid_output` (expected `supported`) |

**What the trace showed:** GPT cited the allowed effect on `capture:2`, but the snapshot did not show who the actor was or how they were related to the plan. The human confirmed the positive observation; the model did not have enough context to support the more specific claim.

---

## 4 · Improve and measure

- **Engineering change:** Specify the exact evidence artifact ID in the prompt. On the same six synthetic review stages per model, successful evidence reads went from **0/6 to 6/6** for GPT and **4/6 to 6/6** for GLM. The tool boundary stayed fixed.
- **Evidence comparison after the fix:** Expected decisions matched **3/3 → 2/3** for GPT and **2/3 → 1/3** for GLM (status-only baseline → reviewed-effect variant; failures count as misses). The unknown-relationship case stayed `unresolved` in both configurations for both models.
- **Browser replay:** We added two independently reviewed labels to the same observation: `plan_creator` and `plan_detail`. Both status-only baselines stayed `unresolved`. In the enriched variant, GPT changed from `unresolved` to **`supported`**, with citations passing the harness checks; GLM still returned **`invalid_output`**.
- **Limit:** This supports only the observed creator's access, not the full participant-only policy. Nonparticipant behavior remains unverified. These are case-level results, not vulnerability precision or recall.

**Execution records:** The [live discovery coverage report](track-b-discovery-coverage.md) lists the runtime checks and what remains untested. The separate [sanitized JSON report](track-b-dast-results.json) contains model replays and synthetic evaluations, with expected and actual decisions, citation ranges, and failure categories. Citation line numbers refer to the one-based `capture_lines` array in each row.
