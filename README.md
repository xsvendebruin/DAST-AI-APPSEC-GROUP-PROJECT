# Open Inwoner access-control evidence review

Run the course harness from a terminal without VS Code. Start with the
synthetic plan-detail cases: they need neither a running Open Inwoner instance
nor an API key. See [discovery.md](discovery.md) for the candidate routes and
what has been verified locally.

## Set up

With Git and Python 3.12 installed:

```sh
git clone --branch capstone-access-review --recurse-submodules \
  https://github.com/xsvendebruin/DAST-AI-APPSEC-GROUP-PROJECT.git
cd DAST-AI-APPSEC-GROUP-PROJECT
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r course/requirements.txt
mkdir -p reports
```

If you already have this branch checked out, pull it and run
`git submodule update --init` before installing the requirements.

## Run the local live authentication check

With the Python environment active and Open Inwoner running at
`127.0.0.1:9000`, run from the repository root:

```sh
mkdir -p reports
python scripts/capstone-dynamic/profile_check.py --capture-only \
  --output reports/profile-$(date +%Y%m%d-%H%M%S).json
```

This first checks that the public control `/products/` returns HTTP 200.
It then checks that an anonymous GET to `/profile/` redirects to the local
login page, which must also return HTTP 200. The JSON records both cases,
an overall `passed` flag, statuses
and route labels, not response bodies or session data. No AI provider or
credentials are needed. Unexpected status, redirect, or connection errors
return a nonzero exit code. This checks the login requirement, not
authorization between accounts.

## Run the offline smoke test

```sh
python scripts/capstone-dynamic/access_review.py \
  --matrix scripts/capstone-dynamic/plan_detail_matrix.json \
  --synthetic scripts/capstone-dynamic/plan_detail_synthetic.json \
  --output reports/plan-detail-smoke.json
```

The report contains six rows: baseline and variant for each of three cases.
This command prepares evidence and expected decisions; it does not make
model decisions or send HTTP requests. Use a fresh output filename on reruns.

## Compare the two models on the same synthetic cases

With the course CheaperInference configuration below, run:

```sh
for model in gpt-oss-120b glm-5.3-flash; do
  python scripts/capstone-dynamic/access_review.py \
    --matrix scripts/capstone-dynamic/plan_detail_matrix.json \
    --synthetic scripts/capstone-dynamic/plan_detail_synthetic.json \
    --live --model "$model" --output "reports/plan-detail-$model.json"
done
```

Each report contains six evaluations: three synthetic cases, each with a
status-only baseline and a variant that adds the verified effect when available.
Compare baseline and variant within each model first, then compare equivalent
rows across models. Check decisions, citations, and failures. A report may be
saved even when the command exits nonzero because of mismatches. The
unknown-relationship case should stay `unresolved` in both configurations.
These scores measure fixture interpretation, not authorization in Open Inwoner.
If everyone in a class of 30–40 runs both models, expect 360–480 review stages
for one pass, or 720–960 with one repeat. Each stage can make multiple model
calls; usage and the effect of simultaneous starts depend on the provider.

## Review approved observations with the course model

Set `OPENAI_BASE_URL` and `OPENAI_API_KEY` using the
[course CheaperInference setup](course/README.md#cheaperinference-classroom-setup).
The reviewer defaults to `gpt-oss-120b`. Supply independently reviewed, non-sensitive
metadata in the [example format](scripts/capstone-dynamic/plan_detail_synthetic.json):

```sh
python scripts/capstone-dynamic/access_review.py \
  --matrix scripts/capstone-dynamic/plan_detail_matrix.json \
  --captures reports/reviewed-plan-detail.json --live \
  --output reports/plan-detail-review.json
```

Provide one observation per case ID. If the actor or sharing relationship
cannot be independently verified, omit `verified_effect`. Do not include
credentials, cookies, raw captures, or personal data. The model reads the
provided evidence only; it does not contact the application. Check the
report for failed runs and mismatches, and review the cited evidence before
accepting any conclusion.

For the plan-detail positive control, the variant can also receive the labels
`"verified_actor_relationship": "plan_creator"` and
`"verified_page": "plan_detail"` when independently confirmed. These labels
describe the observation, not the participation policy. Do not include actual
actor or plan identifiers. The baseline still receives only the HTTP status.

For details on the workflow and tests, see the
[harness guide](scripts/capstone-dynamic/README.md).
