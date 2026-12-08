import unittest
from unittest.mock import patch

from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage

from profile_check import capture, evidence_views, review
from failure_demo import reply
from source_reader import TOOL_NAME


class ScriptedReviewer(FakeMessagesListChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


class ProfileCheckTests(unittest.TestCase):
    def test_capture_follows_only_expected_local_login_and_redacts_metadata(self):
        with patch("profile_check.get_local", side_effect=[
            (302, "/accounts/login/?next=%2Fmijn-profiel%2F"), (200, None),
        ]) as get:
            observation = capture()
        self.assertEqual([call.args[0] for call in get.call_args_list],
                         ["/mijn-profiel/", "/accounts/login/?next=/mijn-profiel/"])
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
