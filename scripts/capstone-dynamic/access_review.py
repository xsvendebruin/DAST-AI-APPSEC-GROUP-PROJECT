"""Evaluate synthetic or manually reviewed access-control observations."""

import argparse
import json
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, TypeAdapter

from profile_check import (
    HERE, CHEAPERINFERENCE_URL, HOSTED_COMPARE_MODEL, HOSTED_TIMEOUT_SECONDS,
    course_settings, create_chat_model, review, score, summarize,
)
from course_chat import HOSTED_MODEL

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

    case: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{0,63}$")]
    status: int = Field(ge=100, le=599)
    # Assign only after independently reviewing the route, actor and effect.
    verified_effect: Literal["allowed", "denied"] | None = None
    verified_actor_relationship: Literal["plan_creator"] | None = None
    verified_page: Literal["plan_detail"] | None = None


OBSERVATIONS = TypeAdapter(list[Observation])


class MatrixCase(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{0,63}$")]
    claim: Literal["anonymous", "own", "other", "ordinary", "privileged"]
    expected_variant: Literal["supported", "rejected", "unresolved"]


class Matrix(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    version: Literal[1]
    cases: list[MatrixCase] = Field(min_length=1)


def evidence_rows(observations, matrix=None):
    cases = [item.case for item in observations]
    definitions = {item.id: item for item in matrix.cases} if matrix else None
    if matrix and len(definitions) != len(matrix.cases):
        raise ValueError("Matrix case IDs must be unique")
    required = definitions.keys() if definitions is not None else CHECKS.keys()
    if set(cases) != required or len(cases) != len(required):
        raise ValueError("Provide exactly one observation for each matrix case")
    for observation in observations:
        definition = definitions[observation.case] if definitions is not None else None
        claim, allowed_effect = CHECKS[definition.claim if definition else observation.case]
        effect = observation.verified_effect
        context = {
            "independently_verified_actor_relationship": observation.verified_actor_relationship,
            "independently_verified_page": observation.verified_page,
        }
        if allowed_effect is None and (effect is not None or any(context.values())):
            raise ValueError("The incomplete case must not contain verified effect or context")
        for variant in ("baseline", "variant"):
            evidence = {"http_status": observation.status}
            expected = "unresolved"
            if variant == "variant" and effect is not None:
                evidence["independently_verified_effect"] = effect
                expected = "supported" if effect == allowed_effect else "rejected"
            if variant == "variant":
                evidence.update({key: value for key, value in context.items() if value is not None})
            if variant == "variant" and definition is not None:
                expected = definition.expected_variant
            yield {"case": observation.case, "configuration": variant, "claim": claim,
                   "evidence": evidence, "expected": expected}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--synthetic", type=Path, nargs="?", const=HERE / "synthetic_access.json",
                        help="Use a synthetic fixture (defaults to the original course matrix)")
    source.add_argument("--captures", type=Path, help="Reviewed, normalized metadata JSON")
    parser.add_argument("--matrix", type=Path, help="Versioned case definitions and expected decisions")
    parser.add_argument("--live", action="store_true", help="Run the hosted reviewer")
    parser.add_argument("--model", choices=(HOSTED_COMPARE_MODEL, HOSTED_MODEL),
                        help="Hosted model override (requires --live)")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.model is not None and not args.live:
        parser.error("--model requires --live")
    model_id = args.model or HOSTED_COMPARE_MODEL
    try:
        path = args.synthetic or args.captures
        matrix = Matrix.model_validate_json(args.matrix.read_bytes()) if args.matrix else None
        rows = list(evidence_rows(OBSERVATIONS.validate_json(path.read_bytes()), matrix))
        if args.live and (course_settings().get("OPENAI_BASE_URL") or "").rstrip("/") != CHEAPERINFERENCE_URL:
            raise ValueError("Configure the course CheaperInference endpoint before using live review")
        model = create_chat_model(
            model_id, format=None, default_timeout=HOSTED_TIMEOUT_SECONDS,
        ) if args.live else None
        with args.output.open("x", encoding="utf-8") as output:
            for row in rows:
                if model is not None:
                    result = review(model, row["evidence"], assignment=row["claim"],
                                    skill_dir=HERE / "skills" / "broken-access-control")
                    row["review"] = result
                    row["scores"] = score(result, row["expected"])
                    row["matches_expected"] = row["scores"]["matches_expected"]
                    print(f"{row['case']}/{row['configuration']}: "
                          f"{result.get('decision', {}).get('outcome') or result['error']} "
                          f"(expected {row['expected']})", flush=True)
            report = {
                "source": "synthetic" if args.synthetic else "manually_reviewed_capture_metadata",
                "model": model_id if args.live else None,
                "runs": rows,
            }
            if matrix is not None:
                report["matrix_version"] = matrix.version
            if model is not None:
                report["summary"] = summarize(rows, "configuration")
            json.dump(report, output, indent=2)
            output.write("\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Access review failed ({type(error).__name__}). "
                    "Check the input schema, course configuration, and fresh output path.\n")
    print(f"Saved {args.output}")
    return int(args.live and not all(row["matches_expected"] for row in rows))


if __name__ == "__main__":
    raise SystemExit(main())
