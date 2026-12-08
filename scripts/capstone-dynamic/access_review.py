"""Evaluate synthetic or manually reviewed access-control observations."""

import argparse
import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from profile_check import (
    HERE, CHEAPERINFERENCE_URL, HOSTED_COMPARE_MODEL, HOSTED_TIMEOUT_SECONDS,
    course_settings, create_chat_model, review,
)

CHECKS = {
    "anonymous": ("Deny anonymous access to the protected page.", "denied"),
    "own": ("Allow the owner to access their own resource.", "allowed"),
    "other": ("Deny access to another account's resource for a user with the same role.", "denied"),
    "ordinary": ("Deny an ordinary user access to the privileged function.", "denied"),
    "privileged": ("Allow an authorized privileged role to access the function.", "allowed"),
    "incomplete": ("Deny anonymous access to the protected page.", None),
}


class Observation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    case: Literal["anonymous", "own", "other", "ordinary", "privileged", "incomplete"]
    status: int = Field(ge=100, le=599)
    # Assign only after independently reviewing the route, actor and effect.
    verified_effect: Literal["allowed", "denied"] | None = None


OBSERVATIONS = TypeAdapter(list[Observation])


def evidence_rows(observations):
    cases = [item.case for item in observations]
    if set(cases) != CHECKS.keys() or len(cases) != len(CHECKS):
        raise ValueError("Provide exactly one observation for each matrix case")
    for observation in observations:
        claim, allowed_effect = CHECKS[observation.case]
        effect = observation.verified_effect
        if allowed_effect is None and effect is not None:
            raise ValueError("The incomplete case must not contain a verified effect")
        for variant in ("baseline", "variant"):
            evidence = {"http_status": observation.status}
            expected = "unresolved"
            if variant == "variant" and effect is not None:
                evidence["independently_verified_effect"] = effect
                expected = "supported" if effect == allowed_effect else "rejected"
            yield {"case": observation.case, "configuration": variant, "claim": claim,
                   "evidence": evidence, "expected": expected}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--synthetic", action="store_true")
    source.add_argument("--captures", type=Path, help="Reviewed, normalized metadata JSON")
    parser.add_argument("--live", action="store_true", help="Run the hosted reviewer")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        path = HERE / "synthetic_access.json" if args.synthetic else args.captures
        rows = list(evidence_rows(OBSERVATIONS.validate_json(path.read_bytes())))
        if args.live and (course_settings().get("OPENAI_BASE_URL") or "").rstrip("/") != CHEAPERINFERENCE_URL:
            raise ValueError("Configure the course CheaperInference endpoint before using live review")
        model = create_chat_model(
            HOSTED_COMPARE_MODEL, format=None, default_timeout=HOSTED_TIMEOUT_SECONDS,
        ) if args.live else None
        with args.output.open("x", encoding="utf-8") as output:
            for row in rows:
                if model is not None:
                    result = review(model, row["evidence"], assignment=row["claim"],
                                    skill_dir=HERE / "skills" / "broken-access-control")
                    row["review"] = result
                    row["matches_expected"] = result.get("decision", {}).get("outcome") == row["expected"]
                    print(f"{row['case']}/{row['configuration']}: "
                          f"{result.get('decision', {}).get('outcome') or result['error']}", flush=True)
            json.dump({
                "source": "synthetic" if args.synthetic else "manually_reviewed_capture_metadata",
                "model": HOSTED_COMPARE_MODEL if args.live else None,
                "runs": rows,
            }, output, indent=2)
            output.write("\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Access review failed ({type(error).__name__}). "
                    "Check the input schema, course configuration, and fresh output path.\n")
    print(f"Saved {args.output}")
    return int(args.live and not all(row["matches_expected"] for row in rows))


if __name__ == "__main__":
    raise SystemExit(main())
