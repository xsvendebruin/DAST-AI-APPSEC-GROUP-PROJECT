import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage

import profile_check
from profile_check import capture, evidence_views, review, score, summarize
from failure_demo import reply
from source_reader import TOOL_NAME


HERE = Path(__file__).resolve().parent


def run_main(*args):
    with patch.object(sys, "argv", ["profile_check.py", *args]), \
            redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        return profile_check.main()


class ScriptedReviewer(FakeMessagesListChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


class ProfileCheckTests(unittest.TestCase):
    def test_capture_follows_only_expected_local_login_and_redacts_metadata(self):
        with patch("profile_check.get_local", side_effect=[
            (302, "/accounts/login/?next=%2Fprofile%2F"), (200, None),
        ]) as get:
            observation = capture()
        self.assertEqual([call.args[0] for call in get.call_args_list],
                         ["/profile/", "/accounts/login/?next=/profile/"])
        self.assertEqual(evidence_views(observation)[-1][2:], ({"final_status": 200}, "unresolved"))

        with patch("profile_check.get_local", return_value=(302, "//example.org/accounts/login/")) as get:
            with self.assertRaises(ValueError):
                capture()
            get.assert_called_once()

    def test_workflow_rejects_citation_outside_capture(self):
        for line, status, error in [(1, "complete", None), (2, "failed", "unsupported_reference")]:
            with self.subTest(line=line):
                model = ScriptedReviewer(responses=[
                    AIMessage(content="", tool_calls=[
                        {"name": TOOL_NAME, "args": {"artifact": "capture"}, "id": "read-1"},
                    ]),
                    reply(decisions=[{
                        "candidate_id": "review-1", "outcome": "unresolved",
                        "explanation": "The final status does not identify the route.",
                        "evidence": [{"artifact": "capture", "start_line": line, "end_line": line}],
                        "unresolved_assumptions": ["The redirect metadata is missing."],
                    }]),
                ])
                result = review(model, {"final_status": 200})
                self.assertEqual(result["status"], status)
                self.assertEqual(result.get("error"), error)

    def test_capture_stops_before_login_request_for_unexpected_redirects(self):
        for location in ["/accounts/login/?next=/elders/", "/accounts/login/?next=/profile/&x=1",
                         "/accounts/login/?next=/profile/#top", "http://127.0.0.1:9000/accounts/login/"]:
            with self.subTest(location=location), \
                    patch("profile_check.get_local", return_value=(302, location)) as get:
                with self.assertRaises(ValueError):
                    capture()
                get.assert_called_once_with("/profile/")
        with patch("profile_check.get_local", return_value=(200, None)) as get, self.assertRaises(ValueError):
            capture()
        get.assert_called_once()
        with patch("profile_check.get_local", side_effect=[
            (302, "/accounts/login/?next=/profile/"), (500, None),
        ]), self.assertRaises(ValueError):
            capture()

    def test_capture_only_writes_allowlisted_metadata_without_model_call(self):
        responses = [(200, None), (302, "/accounts/login/?next=/profile/"), (200, None)]
        with TemporaryDirectory(dir=HERE) as directory, \
                patch("profile_check.get_local", side_effect=responses), \
                patch("profile_check.create_chat_model") as create:
            output = Path(directory) / "capture.json"
            self.assertEqual(run_main("--capture-only", "--output", str(output)), 0)
            report = json.loads(output.read_text(encoding="utf-8"))
            with self.assertRaises(SystemExit):
                run_main("--capture-only", "--output", str(output))
        create.assert_not_called()
        self.assertTrue(report["passed"])
        self.assertEqual(report["public_control"], {
            "request_path": "/products/", "expected_status": 200, "status": 200, "passed": True,
        })
        self.assertEqual(set(report["observation"]), {
            "request_path", "role", "initial_status", "login_redirect_path", "next", "final_path", "final_status",
        })

    def test_capture_only_reports_failed_public_control_even_when_profile_redirects(self):
        responses = [(503, None), (302, "/accounts/login/?next=/profile/"), (200, None)]
        with TemporaryDirectory(dir=HERE) as directory, \
                patch("profile_check.get_local", side_effect=responses):
            output = Path(directory) / "capture.json"
            self.assertEqual(run_main("--capture-only", "--output", str(output)), 1)
            report = json.loads(output.read_text(encoding="utf-8"))
        self.assertFalse(report["passed"])
        self.assertEqual(report["public_control"]["status"], 503)
        self.assertEqual(report["observation"]["initial_status"], 302)

    def test_scores_separate_artifact_citation_and_outcome(self):
        read = [{"status": "ok", "artifact_id": "capture", "start_line": 1, "end_line": 1}]
        runs = [
            {"mode": "baseline", "scores": score({"status": "complete", "tool_requests": read,
                                                   "decision": {"outcome": "unresolved"}}, "unresolved")},
            {"mode": "baseline", "scores": score({"status": "failed", "tool_requests": read,
                                                   "error": "unsupported_reference"}, "unresolved")},
            {"mode": "variant", "scores": score({"status": "failed", "tool_requests": [],
                                                  "error": "invalid_output"}, "supported")},
        ]
        self.assertEqual(summarize(runs, "mode"), {
            "baseline": {"runs": 2, "artifact_read": 2, "citations_checked": 1, "matches_expected": 1},
            "variant": {"runs": 1, "artifact_read": 0, "citations_checked": 0, "matches_expected": 0},
        })
