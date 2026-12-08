import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from pydantic import ValidationError

import access_review
from access_review import OBSERVATIONS, evidence_rows

HERE = Path(__file__).resolve().parent
SYNTHETIC = HERE / "synthetic_access.json"


def observations(**changes):
    items = json.loads(SYNTHETIC.read_text(encoding="utf-8"))
    for item in items:
        item.update(changes.get(item["case"], {}))
    return OBSERVATIONS.validate_python(items)


def run_main(*args):
    with patch.object(sys, "argv", ["access_review.py", *args]), \
            redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        try:
            return access_review.main()
        except SystemExit as exit:
            return exit.code


class AccessReviewTests(unittest.TestCase):
    def test_plan_matrix_scores_against_independent_expectation(self):
        defs = access_review.Matrix.model_validate_json((HERE / "plan_detail_matrix.json").read_bytes())
        items = OBSERVATIONS.validate_json((HERE / "plan_detail_synthetic.json").read_bytes())
        rows = list(evidence_rows(items, defs))
        self.assertEqual(len(rows), 6)
        variants = {row["case"]: row for row in rows if row["configuration"] == "variant"}
        self.assertEqual(variants["plan-not-shared"]["expected"], "supported")
        self.assertEqual(variants["plan-relationship-unknown"]["evidence"], {"http_status": 200})
        self.assertEqual(variants["plan-relationship-unknown"]["expected"], "unresolved")
        changed = [item.model_copy(update={"verified_effect": "allowed"})
                   if item.case == "plan-not-shared" else item for item in items]
        row = next(row for row in evidence_rows(changed, defs)
                   if row["case"] == "plan-not-shared" and row["configuration"] == "variant")
        self.assertEqual(row["expected"], "supported")
        self.assertEqual(row["evidence"]["independently_verified_effect"], "allowed")
        with self.assertRaises(ValueError):
            list(evidence_rows(items[:-1], defs))

    def test_synthetic_matrix_expects_unresolved_baseline_and_verified_variant(self):
        rows = list(evidence_rows(OBSERVATIONS.validate_json(SYNTHETIC.read_bytes())))
        expected = {(row["case"], row["configuration"]): row["expected"] for row in rows}
        self.assertEqual(len(rows), 12)
        self.assertTrue(all(row["expected"] == "unresolved" for row in rows if row["configuration"] == "baseline"))
        self.assertEqual({case: expected[case, "variant"] for case in access_review.CHECKS}, {
            "anonymous": "supported", "own": "supported", "other": "rejected",
            "ordinary": "supported", "privileged": "supported", "incomplete": "unresolved",
        })
        for row in rows:
            self.assertEqual("independently_verified_effect" in row["evidence"],
                             row["configuration"] == "variant" and row["case"] != "incomplete")

    def test_verified_browser_context_is_only_available_to_variant(self):
        items = observations(own={"verified_actor_relationship": "plan_creator",
                                  "verified_page": "plan_detail"})
        baseline, variant = [row["evidence"] for row in evidence_rows(items) if row["case"] == "own"]
        self.assertEqual(baseline, {"http_status": 200})
        self.assertEqual(variant["independently_verified_actor_relationship"], "plan_creator")
        self.assertEqual(variant["independently_verified_page"], "plan_detail")
        with self.assertRaises(ValidationError):
            observations(own={"verified_page": "/collaborate/raw-identifier/"})

    def test_rejects_incomplete_matrix_and_unreviewed_fields(self):
        items = observations()
        for invalid in (items[:-1], items + items[:1]):
            with self.assertRaises(ValueError):
                list(evidence_rows(invalid))
        with self.assertRaises(ValueError):
            list(evidence_rows(observations(incomplete={"verified_effect": "denied"})))
        for change in ({"url": "http://127.0.0.1:9000/"}, {"status": "200"}, {"verified_effect": "maybe"}):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                observations(anonymous=change)

    def test_offline_matrix_makes_no_model_call_and_keeps_existing_output(self):
        with TemporaryDirectory(dir=HERE) as directory, patch("access_review.create_chat_model") as create:
            output = Path(directory) / "matrix.json"
            self.assertEqual(run_main("--synthetic", "--output", str(output)), 0)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(run_main("--synthetic", "--output", str(output)), 1)
        create.assert_not_called()
        self.assertIsNone(report["model"])
        self.assertNotIn("summary", report)
        self.assertEqual(len(report["runs"]), 12)

    def test_live_review_scores_each_run_and_fails_on_mismatch(self):
        def fake_review(model, evidence, **kwargs):
            outcome = "supported" if "independently_verified_effect" in evidence else "unresolved"
            return {"status": "complete", "decision": {"outcome": outcome}, "tool_requests": [
                {"status": "ok", "artifact_id": "capture", "start_line": 1, "end_line": len(evidence)},
            ]}

        with TemporaryDirectory(dir=HERE) as directory, \
                patch("access_review.course_settings", return_value={"OPENAI_BASE_URL": access_review.CHEAPERINFERENCE_URL}), \
                patch("access_review.create_chat_model", return_value=object()), \
                patch("access_review.review", side_effect=fake_review):
            output = Path(directory) / "review.json"
            self.assertEqual(run_main("--synthetic", "--live", "--output", str(output)), 1)
            report = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(report["model"], "gpt-oss-120b")
        self.assertEqual(report["summary"]["baseline"],
                         {"runs": 6, "artifact_read": 6, "citations_checked": 6, "matches_expected": 6})
        self.assertEqual(report["summary"]["variant"]["matches_expected"], 5)
        self.assertEqual([row["case"] for row in report["runs"] if not row["matches_expected"]], ["other"])

    def test_live_review_requires_course_endpoint(self):
        with TemporaryDirectory(dir=HERE) as directory, \
                patch("access_review.course_settings", return_value={}), \
                patch("access_review.create_chat_model") as create:
            output = Path(directory) / "review.json"
            self.assertEqual(run_main("--synthetic", "--live", "--output", str(output)), 1)
            self.assertFalse(output.exists())
        create.assert_not_called()

    def test_live_model_override_is_used_and_recorded(self):
        with TemporaryDirectory(dir=HERE) as directory, \
                patch("access_review.course_settings", return_value={"OPENAI_BASE_URL": access_review.CHEAPERINFERENCE_URL}), \
                patch("access_review.create_chat_model") as create, \
                patch("access_review.review", return_value={"status": "failed", "error": "fixture failure",
                                                          "tool_requests": []}):
            output = Path(directory) / "review.json"
            self.assertEqual(run_main("--synthetic", "--live", "--model", "glm-5.3-flash",
                                      "--output", str(output)), 1)
            report = json.loads(output.read_text(encoding="utf-8"))
        create.assert_called_once_with("glm-5.3-flash", format=None,
                                       default_timeout=access_review.HOSTED_TIMEOUT_SECONDS)
        self.assertEqual(report["model"], "glm-5.3-flash")

    def test_model_override_requires_live(self):
        with TemporaryDirectory(dir=HERE) as directory, patch("access_review.create_chat_model") as create:
            output = Path(directory) / "review.json"
            self.assertEqual(run_main("--synthetic", "--model", "glm-5.3-flash", "--output", str(output)), 2)
            self.assertFalse(output.exists())
        create.assert_not_called()
