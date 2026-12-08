# DAST AI AppSec group project

Our final group project for the AI AppSec course: an agentic workflow that tests a running web application (DAST) and reports the vulnerabilities it finds, with the request and response as evidence for each one.

## What we are building

| Item | Our choice |
| --- | --- |
| Track | B: DAST (dynamic analysis) |
| Target | [Open Inwoner](https://github.com/maykinmedia/open-inwoner), a Django citizen portal, running locally in Docker |
| Proposed focus | Broken access control between two citizen accounts (can user A read or change what belongs to user B?) |
| Proposed scope | The self-contained parts: accounts and profile, plans, product catalogue, search. Views that need external case or customer backends are out of scope. |
| Workflow | map → plan → test → verify → report |

Focus and scope are proposals. We confirm them together in the kickoff below.

## Who does what

Put your name in the first column.

| Name | Role | Owns | Starts from | Later |
| --- | --- | --- | --- | --- |
| | **1. Target and answer key** | Running Open Inwoner locally, two citizen test users plus an admin, seed data, and the answer key built by hand in a browser. | Open Inwoner's `docker-compose.yml` | Independently judges each finding as supported, rejected or unresolved, and writes the security assessment. |
| | **2. HTTP tool** | The custom tool with limits enforced in Python: local host and port only, request caps per stage and run, destructive methods blocked. Also Django login and CSRF handling, keeping cookies out of prompts and records. | Exercise 09 collector, exercise 04a tool wrapper | Records every run: requests, responses, failures, time. |
| | **3. Agent workflow** | The DeepAgents stages with call and time limits, and the Python checks on each handoff. | Exercise 08 `agent_workflow.py`, exercise 23 `deepagent_skills_demo.py` | Traces where a run went wrong first. |
| | **4. Skills, prompts and evaluation** | A `SKILL.md` for access-control evidence review, the stage prompts, and the evaluation plan written before the build. | `authorization-review`, `xss-evidence-review` and exercise 23's `security-report` skills | Scores baseline against the one improvement, and writes the retrospective and presentation. |

## Kickoff, all four together

1. Confirm the focus and the scope.
2. Agree the JSON each stage hands to the next, so we can build in parallel.
3. Person 1 starts pulling the Docker stack straight away. It is large and the first pull takes a while.
4. Ask the instructor to approve Open Inwoner as a target. The course lists only Juice Shop for DAST.

## Order of work

1. **Thin path first.** Persons 2 and 3 connect one path end to end: log in, send one request, get one decision. No extra stages until this works.
2. **Answer key and evaluation plan** are ready before the first real run (persons 1 and 4).
3. **Baseline run**, done together. Save the full record.
4. **One improvement.** Change one thing (a prompt, a skill, a tool or the verify stage). Keep the model, target and answer key the same.
5. **Compare** the two runs finding by finding.
6. **Write up and present**: security assessment, retrospective, presentation.

## Stage handoffs

To be filled in at kickoff. One row per stage.

| Stage | Job | Input | Output |
| --- | --- | --- | --- |
| Map | Find the pages, endpoints and inputs in scope | | |
| Plan | Choose the access-control tests per endpoint | | |
| Test | Send the requests through the HTTP tool and save each request and response | | |
| Verify | Check each response for clear evidence, repeat when unclear | | |
| Report | Write each supported finding with request, response, impact and fix | | |

## What the project must contain

- At least one skill and one custom tool that we wrote or adapted.
- At least one bounded DeepAgents stage.
- Evidence for every finding: the request and the response.
- A saved record of every run: each stage's output, tool calls, failures and time.
- An answer key, a baseline run, one improvement and a finding-by-finding comparison.
- A security assessment and an engineering retrospective.

Every finding gets one label: **supported**, **rejected** or **unresolved**.

## Open points

- **Instructor approval** for Open Inwoner is not confirmed yet.
- **Answer key.** Open Inwoner is not intentionally vulnerable, so we may not find three known vulnerabilities in scope. If so, we report reviewed, supported, rejected and unresolved counts instead of precision and recall, and use correctly enforced controls as our "looks risky but is safe" cases.
- **Login.** Django's CSRF tokens and session cookies make the HTTP tool the critical path. Whoever has spare time pairs with person 2.

## Rules

- Test only the local Open Inwoner instance on your own machine. Never the public demo site or any real municipality's portal.
- Python enforces every limit. The prompt does not keep the agent in scope.
- No vulnerability claim without evidence. A model's confidence is not evidence.
- **This repository is public.** Keep API keys, `.env` files, passwords, cookies and session tokens out of Git, prompts and reports. Run output goes in `results/`, which Git ignores.
- If we find a real vulnerability in Open Inwoner, we do not publish it here. We report it privately to the maintainers first.
