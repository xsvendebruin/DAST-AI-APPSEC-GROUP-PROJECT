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

## Review approved observations with the course model

Set `OPENAI_BASE_URL` and `OPENAI_API_KEY` using the
[course CheaperInference setup](course/README.md#cheaperinference-classroom-setup).
The reviewer uses `gpt-oss-120b`. Supply independently reviewed, non-sensitive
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

For details on the workflow and tests, see the
[harness guide](scripts/capstone-dynamic/README.md).
