# Open Inwoner profile login check

Initialize the pinned course submodule and install its requirements. No IDE
is needed.

```sh
git submodule update --init
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r course/requirements.txt
```

Start the local Open Inwoner test instance at `127.0.0.1:9000`.
The harness sends only anonymous GETs to the fixed `/profile/` and
`/accounts/login/` routes plus the fixed public `/products/` control in
`--capture-only` mode. This mode prints the observed statuses, writes a
JSON report with both checks, and does not call a model.

```sh
mkdir -p reports
python scripts/capstone-dynamic/profile_check.py --capture-only --output reports/profile-capture.json
python scripts/capstone-dynamic/profile_check.py \
  --output reports/profile-comparison.json
```

Use fresh output filenames. The second command uses `gpt-oss-120b` with the
[course CheaperInference configuration](../../course/README.md#cheaperinference-classroom-setup).
Set `OPENAI_BASE_URL` and `OPENAI_API_KEY` in the process environment or in
`course/.env`; never commit them.
It sends only fixed route labels, the anonymous role, and numeric status
codes to the model. It does not save or send raw URLs, response bodies,
cookies, or credentials. The model can only read the registered evidence
snapshot, not send requests. See the [course starter](../../docs/final-group-project/DYNAMIC-START.md).

| Case | Baseline: status only | Variant |
| --- | --- | --- |
| Complete local observation | Unresolved | Supported with the redirect metadata |
| Deliberately incomplete excerpt of the same observation | Unresolved | Unresolved |

The comparison holds the model and skill fixed. A result other than the
expected outcome, or a failed capture or review, produces a nonzero exit.
Independently check the cited evidence in the JSON report before accepting
the reasoning. This evaluates the observed anonymous login redirect only,
not ownership checks or portal-wide security.

Workflow: fixed local GETs → allowlisted evidence snapshot → one bounded
DeepAgents validation stage using the [profile login skill](skills/profile-login/SKILL.md)
→ deterministic citation and expected-outcome checks → JSON report.

## Broader access-control matrix

```sh
python scripts/capstone-dynamic/access_review.py --synthetic --output reports/matrix.json
python scripts/capstone-dynamic/access_review.py --captures reviewed.json --live --output reports/review.json
python -m unittest discover -s scripts/capstone-dynamic -v
```

Use the [synthetic matrix](synthetic_access.json) as the input format for manually
reviewed observations. Set `verified_effect` only after checking actor, target,
and effect independently. Do not include raw captures or personal data. Without
`--live` the command prepares the evidence matrix without a model call. Live
review uses the [broken access control skill](skills/broken-access-control/SKILL.md)
and does not interact with the target.

## Discovery matrix: plan detail

The [discovery report](../../discovery.md) confirms the local plan-detail route
and creator workflow, but not nonparticipant behavior. Run the three synthetic
cases without contacting the model or application:

```sh
mkdir -p reports
python scripts/capstone-dynamic/access_review.py \
  --matrix scripts/capstone-dynamic/plan_detail_matrix.json \
  --synthetic scripts/capstone-dynamic/plan_detail_synthetic.json \
  --output reports/plan-detail-smoke.json
```

Use a fresh report filename. Replace `--synthetic <fixture>` with
`--captures <reviewed-metadata.json>` to prepare approved observations in
the same format. Add `--live` for the hosted review of approved, non-sensitive
metadata. Provide exactly one observation per matrix ID. Independently verify
the route, synthetic account, and relationship before setting `verified_effect`;
omit it if any of them is unknown. Do not assume that a status means access
was allowed or denied.

The baseline sees only status. The variant additionally sees the verified
effect when available. The versioned matrix supplies the expected result to
the scorer, not the model. This measures interpretation of reviewed
observations; it does not verify the target's authorization itself.
See the [model comparison commands](../../README.md#compare-the-two-models-on-the-same-synthetic-cases)
to run both hosted reviewers on the same fixtures.
