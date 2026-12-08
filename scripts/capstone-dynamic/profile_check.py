"""Capture and review the local Open Inwoner profile login redirect."""

import argparse
import json
import sys
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from urllib.parse import parse_qs, urlsplit

from langsmith import tracing_context
from openai import OpenAIError

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "course" / "scripts" / "exercise-08"))
from deepagent_sast_demo import load_skill
from agent_workflow import (
    HOSTED_TIMEOUT_SECONDS, StageFailure, StagePolicy, covered, observed_reads,
    parse_output, run_agent_stage, stage_prompt, timing_limits,
)
from course_chat import CHEAPERINFERENCE_URL, HOSTED_COMPARE_MODEL, course_settings, create_chat_model
from source_reader import FixtureStore

PROFILE = "/profile/"
LOGIN = "/accounts/login/"
PUBLIC_CONTROL = "/products/"
LIKELY_REDIRECTS = {301, 302, 303, 307, 308}


def get_local(path):
    connection = HTTPConnection("127.0.0.1", 9000, timeout=10)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        return response.status, response.getheader("Location")
    finally:
        connection.close()


def capture():
    status, location = get_local(PROFILE)
    target = urlsplit(location or "")
    login_redirect = (
        status in LIKELY_REDIRECTS
        and not (target.scheme or target.netloc or target.fragment)
        and target.path == LOGIN
        and parse_qs(target.query, max_num_fields=16) == {"next": [PROFILE]}
    )
    if not login_redirect:
        raise ValueError(f"Expected the local profile-to-login redirect; got HTTP {status}")
    final_status, _ = get_local(f"{LOGIN}?next={PROFILE}")
    if final_status != 200:
        raise ValueError(f"Expected HTTP 200 from the login route; got HTTP {final_status}")
    return {"request_path": PROFILE, "role": "anonymous", "initial_status": status,
            "login_redirect_path": LOGIN, "next": PROFILE, "final_path": LOGIN,
            "final_status": final_status}


def evidence_views(observation):
    status_only = {"final_status": observation["final_status"]}
    return (
        ("complete", "baseline", status_only, "unresolved"),
        ("complete", "variant", observation, "supported"),
        ("incomplete", "baseline", status_only, "unresolved"),
        ("incomplete", "variant", status_only, "unresolved"),
    )


def score(result, expected):
    """Score artifact access, citation provenance, and the outcome separately."""
    return {
        "artifact_read": bool(observed_reads(result)),
        "citations_checked": result.get("status") == "complete",
        "matches_expected": result.get("decision", {}).get("outcome") == expected,
    }


def summarize(runs, key):
    summary = {}
    for run in runs:
        counts = summary.setdefault(run[key], {"runs": 0, **dict.fromkeys(run["scores"], 0)})
        counts["runs"] += 1
        for name, passed in run["scores"].items():
            counts[name] += passed
    return summary


def review(model, evidence, *, assignment="Assess whether the captured anonymous profile request was redirected to login.",
           skill_dir=HERE / "skills" / "profile-login"):
    started = perf_counter()
    record = {"model_invocations": 0, "tool_requests": [], "turn_usage": [],
              "over_budget_requests": 0, "first_read_required": False, "stage": "validation"}
    policy = StagePolicy(
        record, can_read=True, deadline=started + timing_limits()[0], require_first_read=True,
    )
    artifact_id = "capture"
    prompt = stage_prompt(
        "validation",
        {"validation": (
            f'Read the evidence first with read_fixture_source({{"artifact": "{artifact_id}"}}). '
            "Use only that exact ID, not the path or the full catalog entry. "
            "Return exactly one decision for review-1. Cite the lines read."
        )},
        load_skill(skill_dir).body,
    )
    task = {
        "candidate_id": "review-1",
        "assignment": assignment,
    }
    try:
        with TemporaryDirectory(prefix="profile-evidence-") as directory:
            root = Path(directory)
            (root / "evidence.md").write_text(
                "\n".join(f"{key}: {value}" for key, value in evidence.items()) + "\n",
                encoding="utf-8",
            )
            store = FixtureStore(root, "profile-evidence", {artifact_id: "evidence.md"})
            with tracing_context(enabled=False):
                message = run_agent_stage("validation", prompt, task, model, store, policy)
            decisions = parse_output("validation", message).decisions
        if [decision.candidate_id for decision in decisions] != ["review-1"]:
            raise StageFailure("missing_or_duplicate_decisions")
        decision = decisions[0]
        if (decision.outcome != "unresolved" and not decision.evidence) or any(
            not covered(ref, observed_reads(record)) for ref in decision.evidence
        ):
            raise StageFailure("unsupported_reference")
        record.update(status="complete", decision=decision.model_dump(mode="json"))
    except StageFailure as error:
        record.update(status="failed", error=error.category)
    except OpenAIError as error:
        record.update(status="failed", error=type(error).__name__)
    return {**record, "seconds": perf_counter() - started}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--capture-only", action="store_true", help="Capture locally without a model call")
    args = parser.parse_args()
    try:
        with args.output.open("x", encoding="utf-8") as output:
            report = {"target": "http://127.0.0.1:9000"}
            try:
                if args.capture_only:
                    status, _ = get_local(PUBLIC_CONTROL)
                    control_passed = status == 200
                    report["public_control"] = {
                        "request_path": PUBLIC_CONTROL, "expected_status": 200,
                        "status": status, "passed": control_passed,
                    }
                    print(f"Anonymous GET {PUBLIC_CONTROL}: HTTP {status} (expected 200)",
                          file=sys.stdout if control_passed else sys.stderr)
                report["observation"] = capture()
                if args.capture_only:
                    observation = report["observation"]
                    print(f"Anonymous GET {PROFILE}: HTTP {observation['initial_status']} "
                          f"to {LOGIN} (HTTP {observation['final_status']})")
                    report["passed"] = control_passed
                else:
                    if (course_settings().get("OPENAI_BASE_URL") or "").rstrip("/") != CHEAPERINFERENCE_URL:
                        raise ValueError("Configure the course CheaperInference endpoint before using live review")
                    model = create_chat_model(
                        HOSTED_COMPARE_MODEL, format=None, default_timeout=HOSTED_TIMEOUT_SECONDS,
                    )
                    report["model"] = HOSTED_COMPARE_MODEL
                    report["runs"] = []
                    for case, mode, evidence, expected in evidence_views(report["observation"]):
                        result = review(model, evidence)
                        observed = result.get("decision", {}).get("outcome")
                        scores = score(result, expected)
                        report["runs"].append({
                            "case": case, "mode": mode, "evidence": evidence, "expected": expected,
                            "matches_expected": scores["matches_expected"], "scores": scores, **result,
                        })
                        print(f"{case}/{mode}: {observed or result['error']} (expected {expected})", flush=True)
                    report["summary"] = summarize(report["runs"], "mode")
                    report["passed"] = all(run["matches_expected"] for run in report["runs"])
            except (OSError, HTTPException, ValueError) as error:
                report["error"] = str(error)
                report["passed"] = False
                print(f"Run failed: {error}", file=sys.stderr)
            json.dump(report, output, indent=2)
            output.write("\n")
    except OSError as error:
        parser.exit(1, f"Cannot write report: {error}\n")
    print(f"Saved {args.output}")
    return int("error" in report or report.get("passed") is False)


if __name__ == "__main__":
    raise SystemExit(main())
