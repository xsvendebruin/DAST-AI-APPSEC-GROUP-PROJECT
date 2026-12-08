# Build prompt: the Track B workflow (stages 2–5)

The workflow part of the build prompt from the `add-workflow-prompt` branch. Hand it to a coding agent working in this repository. Everything else that prompt asked for already exists on `main`, so this version only asks for the parts that still connect them.

## Already on `main`: reuse, do not rebuild

| Part | File | Owner |
| --- | --- | --- |
| HTTP tool, canary check, `run_test`, `positive_control`, `create_tool` | `tools/oip_http.py` (see `tools/README.md`) | Mathias |
| Stage 0 Seed: canaries, object paths, P1 check → `seed.json` | `src/seed.py` | Sebastian |
| Stage 1 Map: GET-only crawl through the tool → `endpoints.json` | `src/crawl.py` | Sebastian |
| Target settings, scope, seed objects | `config/target_config.json` | Sebastian |
| Skill | `skill/bola-evidence-review/` | Sven |
| Stage instructions | `prompts/stage_instructions.json` (use the `plan`, `verify` and `report` keys) | Sven |
| Specification | `OPEN-INWONER-DAST-PLAN.md`, `discovery.md`, `Todo.md` | all |

## Where things are

- `<WORK_DIR>` is this repository. Write every new file inside it.
- `<COURSE_REPO>` is the course repository, read-only. Read its location from the `COURSE_REPO` environment variable, falling back to `config/project.json`. Never hard-code an absolute path.
- Import course modules by adding `<COURSE_REPO>/scripts/...` folders to `sys.path` at runtime. Do not edit or write anything inside `<COURSE_REPO>`.
- Course sources to use: `scripts/exercise-08/agent_workflow.py` (`StagePolicy`, `run_agent_stage`, `parse_output`, `covered`, `observed_reads`), `workflow_contracts.py` (the decision contract), `tests/test_agent_workflow.py` (scripted test model `ModelWithTools`, `read_calls`, `reply`), `scripts/exercise-04a/source_reader.py` (`FixtureStore`), `scripts/extras/exercise-23/skills/security-report/SKILL.md`, and `docs/final-group-project/DYNAMIC-START.md` (the bounded review bridge).

## Hard rules

- Allowed network traffic: only `127.0.0.1`, and the course model endpoint only when a live run is asked for. Default to the scripted model.
- Never use `scripts/exercise-08/fetch_url_tool.py`.
- This repository is public. No API keys, cookies, session IDs, CSRF tokens, passwords, user names or absolute paths in code, config, prompts, logs or run records.
- Use the course Python 3.12 environment and only packages already installed. Report missing packages instead of installing them.
- Do not commit or push.

## Conventions

- Actor labels are the tool's: `alice` (attacker), `bob` (owner of the seeded objects), `carol` (bob's contact, sharing control), `anon`. The `admin` session never reaches the model.
- Keep the `{{NAME}}` placeholders in skill and prompt text and fill them from config at runtime. Where code needs a value, define it once in `config/project.json` or `src/contracts.py`, marked `"proposed": true`. Do not tick items off in `Todo.md`.
- Workflow files belong to Danut: `src/contracts.py`, `src/workflow.py`, `src/compare.py`, `config/project.json`.

## What to build

1. **`src/contracts.py`.** Pydantic models for each stage's handoff, built on the Exercise 08 decision contract. The `{{EVIDENCE_REF}}` cites an `interaction_id` plus a line range of its `body_excerpt` (use `excerpt_first_line`).
2. **`src/workflow.py`** (stages 2–5), reading `seed.json` and `endpoints.json` from the run folder:
   - **Plan** and **Verify** are bounded DeepAgents stages using `StagePolicy` and `run_agent_stage`.
   - **Test** is Python: `positive_control` and `run_test` from the tool, plus `admin_probe` once per run for C4.
   - **Verify** runs once per test. Register each interaction excerpt as a `FixtureStore` artifact, as the DYNAMIC-START bridge does.
   - `--canary-check` switches on the tool's deterministic `canary_check` before the model's verify. This is the one change for the experiment; the baseline is model-only verify.
   - Python validates each stage's output before the next starts. Record failures by type: `blocked_tool_request`, `invalid_model_output`, `missing_evidence`, `timeout`, `backend_unavailable`.
   - **Report** uses the `security-report` skill, adapted from file and line to request and response.
   - CLI flags: `--mode scripted|live`, `--target-config`, `--run-dir`, `--canary-check`. Default `scripted`.
3. **Run records in `results/<run-id>/`.** The config (model ID, prompt and skill hashes, target), each stage's input, output, status and seconds, every tool call (the tool's `save` and `summary`), model call counts and failures. Relative paths only.
4. **`src/compare.py`.** Compares two runs test by test. Against a build with planted vulnerabilities it reports recall over V1–V3 and false alarms over C1–C4 and P1. Against the unmodified build it reports counts only: reviewed, supported, rejected, unresolved.
5. **Tests in `tests/`**, offline with the scripted model and a loopback stand-in like the ones in `tests/test_oip_http.py` and `tests/test_seed_crawl.py`, covering at least:
   - a citation outside the recorded reads fails the provenance check;
   - an unknown artifact gives an unresolved decision;
   - if P1 fails, every decision for that object is unresolved;
   - a planted object readable by `alice` is supported; a refused one is rejected;
   - no secrets or absolute paths in saved run records.

## Order of work

1. Contracts and one test from `seed.json` to `report.md` in scripted mode (milestone M3). Stop and check in.
2. The full workflow and `compare.py`; scripted baseline and `--canary-check` runs (M4–M5).

Keep the first version simple: one working path from start to report before anything else.

## Report back with

- the files created, with a one-line purpose each;
- the exact commands to rerun the tests and the scripted runs;
- test results with real output, failures included;
- the baseline versus `--canary-check` comparison with numerators and denominators;
- every proposed value and which teammate must confirm it.
